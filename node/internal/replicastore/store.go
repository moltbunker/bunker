//go:build (darwin && cgo) || linux

// Package replicastore replicates opaque, already encrypted records among three
// fixed, mutually authenticated voters. Its crash fault model trusts the voters
// to run the protocol and preserve their durable vote. It grants no application
// authority. The caller must authenticate requests and verify signed records.
package replicastore

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
	raftbolt "github.com/hashicorp/raft-boltdb/v2"
	"go.etcd.io/bbolt"
)

const (
	MaxKey         = 256
	MaxValue       = 512 << 10
	MaxList        = 65536
	operationLimit = 12 * time.Second
)

var (
	ErrMissing     = errors.New("storage record missing")
	ErrConflict    = errors.New("storage revision conflict")
	ErrUnavailable = errors.New("storage quorum unavailable")
	ErrLimit       = errors.New("storage request outside limits")
	ErrConfig      = errors.New("invalid storage membership, identity or directory")
)

// Config describes one member. All three IP:port pairs are fixed. TLS uses
// the private cluster CA, never an owner or public web trust root. Bootstrap
// seeds a new group exactly once on one selected node. Do not set it on
// replacement nodes, which must join the two surviving voters.
type Config struct {
	// Scope binds the durable group and its peer handshakes to the same
	// application, owner and quota policy on every restart.
	Scope     [32]byte
	ID        string
	Bind      string
	Peers     map[string]string
	Dir       string
	TLS       *tls.Config
	Bootstrap bool
}

type Store struct {
	group     *raft.Raft
	transport *raft.NetworkTransport
	disk      *raftbolt.BoltStore
	folder    *os.File
	state     *machine
	slots     chan struct{}
	done      chan struct{}
	once      sync.Once
	closeErr  error
}

func (cfg Config) members() (raft.Configuration, error) {
	var c raft.Configuration
	if len(cfg.Peers) != 3 || cfg.Bind == "" || cfg.Peers[cfg.ID] != cfg.Bind {
		return c, ErrConfig
	}
	seen := map[string]bool{}
	for name, address := range cfg.Peers {
		a, err := netip.ParseAddrPort(address)
		if err != nil || a.String() != address || a.Port() == 0 || a.Addr().Zone() != "" || a.Addr().Is4In6() || (!a.Addr().IsLoopback() && !a.Addr().IsGlobalUnicast()) || seen[address] || name == "" || len(name) > 128 {
			return c, ErrConfig
		}
		for _, ch := range name {
			if ch < 0x21 || ch > 0x7e {
				return c, ErrConfig
			}
		}
		seen[address] = true
		c.Servers = append(c.Servers, raft.Server{Suffrage: raft.Voter, ID: raft.ServerID(name), Address: raft.ServerAddress(address)})
	}
	slices.SortFunc(c.Servers, func(a, b raft.Server) int { return strings.Compare(string(a.ID), string(b.ID)) })
	return c, nil
}

// Open takes an exclusive lock on an existing, dedicated private directory.
// A node may be opened before either peer. Operations require an elected
// leader. The owner of a returned store must call Close.
func Open(ctx context.Context, cfg Config) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	members, err := cfg.members()
	if err != nil {
		return nil, err
	}
	stream, err := listen(ctx, cfg)
	if err != nil {
		return nil, err
	}
	ready := false
	s := &Store{done: make(chan struct{}), slots: make(chan struct{}, 16)}
	defer func() {
		if !ready {
			_ = stream.Close()
			_ = s.Close()
		}
	}()
	s.folder, err = lockFolder(cfg.Dir)
	if err != nil {
		return nil, err
	}
	fingerprint := sha256.Sum256(append(append(raft.EncodeConfiguration(members), cfg.Scope[:]...), cfg.ID...))
	fresh, err := inspectMember(cfg.Dir, fingerprint[:])
	if err != nil {
		return nil, err
	}
	s.disk, err = raftbolt.New(raftbolt.Options{Path: filepath.Join(cfg.Dir, "raft.db"), BoltOptions: &bbolt.Options{Timeout: time.Second}})
	if err != nil {
		return nil, ErrUnavailable
	}
	if fresh && s.disk.Set([]byte(memberKey), fingerprint[:]) != nil {
		return nil, ErrUnavailable
	}
	if err = os.Mkdir(filepath.Join(cfg.Dir, "snapshots"), 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, ErrUnavailable
	}
	logger := hclog.NewNullLogger()
	snapshots, err := raft.NewFileSnapshotStoreWithLogger(cfg.Dir, 1, logger)
	if err != nil {
		return nil, ErrUnavailable
	}
	existing, err := raft.HasExistingState(s.disk, s.disk, snapshots)
	if err != nil {
		return nil, ErrUnavailable
	}
	s.state, err = newMachine(cfg.Dir)
	if err != nil {
		return nil, err
	}
	s.transport = raft.NewNetworkTransportWithConfig(&raft.NetworkTransportConfig{
		Stream: stream, Logger: logger, MaxPool: 3, MaxRPCsInFlight: 2, Timeout: 3 * time.Second,
	})
	conf := raft.DefaultConfig()
	conf.Logger = logger
	conf.LocalID = raft.ServerID(cfg.ID)
	// Bound the replication pipeline even when a follower needs the whole log.
	conf.MaxAppendEntries = 4
	conf.TrailingLogs = 8
	conf.SnapshotThreshold = 384
	conf.SnapshotInterval = 8 * time.Second
	if cfg.Bootstrap && !existing {
		if raft.BootstrapCluster(conf, s.disk, s.disk, snapshots, s.transport, members) != nil {
			return nil, ErrUnavailable
		}
	}
	if s.folder.Sync() != nil {
		return nil, ErrUnavailable
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	s.group, err = raft.NewRaft(conf, s.state, s.disk, s.disk, snapshots, s.transport)
	if err != nil {
		return nil, ErrUnavailable
	}
	go func() {
		select {
		case <-s.state.failed:
			_ = s.Close()
		case <-s.done:
		}
	}()
	ready = true
	return s, nil
}

func (s *Store) Close() error {
	s.once.Do(func() {
		close(s.done)
		var stopped raft.Future
		if s.group != nil {
			stopped = s.group.Shutdown()
		}
		if s.transport != nil {
			_ = s.transport.Close()
		}
		if stopped != nil && stopped.Error() != nil {
			s.closeErr = ErrUnavailable
		}
		if s.transport != nil {
			s.transport.CloseStreams()
		}
		if s.state != nil && s.state.db.Close() != nil {
			s.closeErr = ErrUnavailable
		}
		if s.disk != nil && s.disk.Close() != nil {
			s.closeErr = ErrUnavailable
		}
		if s.folder != nil && s.folder.Close() != nil {
			s.closeErr = ErrUnavailable
		}
	})
	return s.closeErr
}

// Leader is a routing hint only. A stale hint cannot authorize a read or write.
func (s *Store) Leader() string {
	select {
	case <-s.done:
		return ""
	default:
	}
	_, id := s.group.LeaderWithID()
	return string(id)
}

// A Raft future may outlive the caller's context. Keep it counted until
// completion even on cancellation so no more than 16 operations can be in flight.
func (s *Store) await(ctx context.Context, command func() []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.group.State() != raft.Leader {
		return ErrUnavailable
	}
	timer := time.NewTimer(operationLimit)
	defer timer.Stop()
	select {
	case <-s.done:
		return ErrUnavailable
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ErrUnavailable
	case s.slots <- struct{}{}:
	}
	// Copy the caller's buffers before it can return, but only after a
	// slot is free. This bounds allocated commands even under contention.
	var data []byte
	if command != nil {
		data = command()
	}
	result := make(chan error, 1)
	go func() {
		defer func() { <-s.slots }()
		if err := ctx.Err(); err != nil {
			result <- err
			return
		}
		if data == nil {
			// Barrier appends a quorum-committed fence, then waits for local apply.
			if s.group.Barrier(time.Second).Error() != nil {
				result <- ErrUnavailable
				return
			}
			result <- nil
			return
		}
		f := s.group.Apply(data, time.Second)
		if f.Error() != nil {
			result <- ErrUnavailable
			return
		}
		switch err := f.Response().(type) {
		case nil:
			result <- nil
		case error:
			result <- err
		default:
			result <- ErrUnavailable
		}
	}()
	select {
	case <-s.done:
		return ErrUnavailable
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ErrUnavailable
	case err := <-result:
		return err
	}
}

// Get and List are served by the leader only after a quorum fence.
func (s *Store) Get(ctx context.Context, key string) ([]byte, error) {
	if len(key) == 0 || len(key) > MaxKey {
		return nil, ErrLimit
	}
	if err := s.await(ctx, nil); err != nil {
		return nil, err
	}
	return s.state.get(key)
}

// List fails on overflow instead of presenting a partial set as complete.
func (s *Store) List(ctx context.Context, prefix string) ([]string, error) {
	if len(prefix) > MaxKey {
		return nil, ErrLimit
	}
	if err := s.await(ctx, nil); err != nil {
		return nil, err
	}
	return s.state.keys(ctx, prefix, MaxList, true)
}

// Entry is an independent copy of a key and opaque value.
type Entry struct {
	Key   string
	Value []byte
}

// Page returns a bounded, ordered page strictly after the cursor. An empty
// cursor starts at the prefix, and only an empty page indicates completion.
// Each page has its own quorum fence.
func (s *Store) Page(ctx context.Context, prefix, after string) ([]Entry, error) {
	if err := s.await(ctx, nil); err != nil {
		return nil, err
	}
	return s.LocalPage(ctx, prefix, after)
}

// LocalPage identifies possible cleanup work without adding Raft log entries.
// It may be stale. Recheck each candidate at quorum before acting on it.
func (s *Store) LocalPage(ctx context.Context, prefix, after string) ([]Entry, error) {
	if len(prefix) > MaxKey || len(after) > MaxKey || after != "" && !strings.HasPrefix(after, prefix) {
		return nil, ErrLimit
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.state.page(ctx, prefix, after)
}

// Keys is a local, possibly stale, bounded diagnostic. It cannot grant access
// or authorize deletion. CAS is still required for any change.
func (s *Store) Keys(prefix string, limit int) ([]string, error) {
	if len(prefix) > MaxKey || limit <= 0 || limit > MaxList {
		return nil, ErrLimit
	}
	return s.state.keys(context.Background(), prefix, limit, false)
}

// LocalStats returns the local entry count and index of the last command
// consumed by the state machine, excluding Raft's own barrier records.
func (s *Store) LocalStats() (keys int, applied uint64, err error) {
	return s.state.stats()
}

// Applied returns the local command index, excluding read barriers. It
// is a precondition for CASAt, never a substitute for a quorum read.
func (s *Store) Applied() (uint64, error) {
	return s.state.applied()
}

// CASAt inserts a new key only if no command has applied since the caller
// began scanning. Recheck the scan after a conflict, including on failover.
func (s *Store) CASAt(ctx context.Context, key string, next []byte, applied uint64) error {
	if len(key) == 0 || len(key) > MaxKey || next == nil || len(next) > MaxValue {
		return ErrLimit
	}
	return s.await(ctx, func() []byte { return encodeAt(key, next, applied) })
}

// CAS commits one comparison and replacement. A nil old value requires
// absence and a nil next value deletes. Zero-length values are distinct from
// absence. After cancellation or leadership loss read back the current value
// before deciding whether to retry: a submitted command may still commit.
func (s *Store) CAS(ctx context.Context, key string, old, next []byte) error {
	if len(key) == 0 || len(key) > MaxKey || len(old) > MaxValue || len(next) > MaxValue {
		return ErrLimit
	}
	return s.await(ctx, func() []byte { return encode(key, old, next) })
}

// CASIf additionally requires another key to still contain expected. Both
// comparisons and the change run inside one committed state-machine entry.
func (s *Store) CASIf(ctx context.Context, key string, old, next []byte, guard string, expected []byte) error {
	if guard == "" || guard == key || len(guard) > MaxKey || expected == nil || len(expected) > MaxValue {
		return ErrLimit
	}
	if len(key) == 0 || len(key) > MaxKey || len(old) > MaxValue || len(next) > MaxValue {
		return ErrLimit
	}
	return s.await(ctx, func() []byte { return encodeIf(key, old, next, guard, expected) })
}
