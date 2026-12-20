//go:build (darwin && cgo) || linux

package secretstore

import (
	"bytes"
	"context"
	"regexp"
	"sort"
	"time"

	"golang.org/x/sys/unix"
)

var label = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]{0,63}$`)

func ValidName(s string) bool { return len(s) <= maxLabel && label.MatchString(s) }

// Open verifies a dedicated 0700 directory and authenticates its current
// state. A new, empty directory starts with no credentials. The caller
// must use the owner-only local key derived for this agent.
func Open(dir string, owner, agent, key [32]byte) (*Store, error) {
	defer clear(key[:])
	return OpenContext(context.Background(), dir, owner, agent, key, time.Now)
}

// OpenContext uses the device's clock for the entire life of the handle
// and honors cancellation while waiting for another process.
func OpenContext(ctx context.Context, dir string, owner, agent, key [32]byte, now func() time.Time) (*Store, error) {
	defer clear(key[:])
	if now == nil || owner == [32]byte{} || agent == [32]byte{} || key == [32]byte{} {
		return nil, ErrInvalid
	}
	s := &Store{dir: dir, owner: owner, agent: agent, key: key, now: now}
	if unix.Lstat(dir, &s.root) != nil {
		s.Close()
		return nil, ErrStorage
	}
	if err := s.transact(ctx, initialize, nil); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) String() string   { return "private secret store" }
func (s *Store) GoString() string { return s.String() }

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.key[:])
	s.closed = true
	return nil
}

// Put always drops any previous grant, even if the value is unchanged.
// The input belongs to the caller, which must clear it after this call.
func (s *Store) Put(ctx context.Context, name string, value []byte) error {
	if !ValidName(name) || len(value) == 0 || len(value) > MaxValueBytes {
		return ErrInvalid
	}
	return s.transact(ctx, update, func(v vault) error {
		if _, present := v[name]; !present && len(v) >= MaxSecrets {
			return ErrCapacity
		}
		v[name] = entry{value: value}
		return nil
	})
}

func (s *Store) Remove(ctx context.Context, name string) error {
	if !ValidName(name) {
		return ErrInvalid
	}
	return s.transact(ctx, update, func(v vault) error {
		delete(v, name)
		return nil
	})
}

func (e entry) active(now time.Time) bool {
	return e.binding != "" && e.issued <= now.UnixNano() && now.UnixNano() < e.until
}

// Grant replaces the one current grant. The owner command must identify
// an approved connector and trusted hosting node before asking for consent.
func (s *Store) Grant(ctx context.Context, name string, node [32]byte, binding string, until time.Time) error {
	if !ValidName(name) || !ValidName(binding) || node == [32]byte{} {
		return ErrInvalid
	}
	return s.transact(ctx, update, func(v vault) error {
		now := s.now().UTC()
		if !until.After(now) || until.After(now.Add(MaxGrant)) || now.UnixNano() <= 0 ||
			!time.Unix(0, until.UnixNano()).Equal(until) || until.UnixNano() <= now.UnixNano() {
			return ErrInvalid
		}
		e, ok := v[name]
		if !ok {
			return ErrMissing
		}
		e.node, e.binding, e.issued, e.until = node, binding, now.UnixNano(), until.UnixNano()
		v[name] = e
		return nil
	})
}

// Revoke and Remove are idempotent. Revocation affects the next request,
// including one made from a handle that predates the revocation.
func (s *Store) Revoke(ctx context.Context, name string) error {
	if !ValidName(name) {
		return ErrInvalid
	}
	return s.transact(ctx, update, func(v vault) error {
		if e, ok := v[name]; ok {
			v[name] = entry{value: e.value}
		}
		return nil
	})
}

func (s *Store) List(ctx context.Context) ([]Info, error) {
	var out []Info
	err := s.transact(ctx, readOnly, func(v vault) error {
		out = make([]Info, 0, len(v))
		now := s.now()
		for name, e := range v {
			i := Info{Name: name, Node: e.node, Binding: e.binding, Active: e.active(now)}
			if e.binding != "" {
				i.Until = time.Unix(0, e.until).UTC()
			}
			out = append(out, i)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Use dispatches one request to a daemon-selected connector. The node must
// be the authenticated peer, never a peer name from a guest. Recheck trust
// before reading the current grant. An already authorized request can
// complete even if revoked during the connector call. No callback runs
// while a store lock is held. The connector must neither retain nor return
// the bytes. Its failures are private, including a panic.
func (s *Store) Use(ctx context.Context, name string, node [32]byte, binding string,
	trusted func([32]byte) bool, use func([]byte) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !ValidName(name) || !ValidName(binding) || node == [32]byte{} ||
		trusted == nil || use == nil || !trustedNow(trusted, node) {
		return ErrDenied
	}
	var value []byte
	var window entry
	err := s.transact(ctx, readOnly, func(v vault) error {
		e, ok := v[name]
		if !ok || !e.active(s.now()) || e.node != node || e.binding != binding {
			return ErrDenied
		}
		value = bytes.Clone(e.value)
		window = entry{binding: e.binding, issued: e.issued, until: e.until}
		return nil
	})
	defer clear(value)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !window.active(s.now()) {
		return ErrDenied
	}
	return invoke(use, value)
}

func trustedNow(trusted func([32]byte) bool, node [32]byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return trusted(node)
}

func invoke(use func([]byte) error, value []byte) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrConnector
		}
	}()
	if use(value) != nil {
		return ErrConnector
	}
	return nil
}
