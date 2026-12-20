//go:build (darwin && cgo) || linux

package agentstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/replicastore"
)

type backend interface {
	Get(context.Context, string) ([]byte, error)
	Page(context.Context, string, string) ([]replicastore.Entry, error)
	LocalPage(context.Context, string, string) ([]replicastore.Entry, error)
	Applied() (uint64, error)
	CASAt(context.Context, string, []byte, uint64) error
	CAS(context.Context, string, []byte, []byte) error
	CASIf(context.Context, string, []byte, []byte, string, []byte) error
}

type service struct {
	store   backend
	owner   digest
	quota   int64
	now     func() time.Time
	gate    chan struct{}
	sweeper sync.Mutex
	after   string
}

// Bound normal staging, leaving room for every active object and one
// interrupted upload when erasing, recovering or expiring a full catalog.
const retirementLimit = 2 * MaxItems

type request struct {
	Op      string `cbor:"1,keyasint"`
	Agent   digest `cbor:"2,keyasint"`
	Base    digest `cbor:"3,keyasint"`
	Next    record `cbor:"4,keyasint"`
	Blob    object `cbor:"5,keyasint"`
	Part    int    `cbor:"6,keyasint"`
	Content []byte `cbor:"7,keyasint"`
}
type response struct {
	Head    record   `cbor:"1,keyasint"`
	Content []byte   `cbor:"2,keyasint"`
	IDs     []string `cbor:"3,keyasint"`
}
type pending struct {
	Writer digest `cbor:"1,keyasint"`
	Blob   object `cbor:"2,keyasint"`
	Until  int64  `cbor:"3,keyasint"`
}

// A retired object is removed only after its replacement is committed.
// Garbage is part of the same consensus entry, so another leader can finish.
type state struct {
	Head    record   `cbor:"1,keyasint"`
	Upload  pending  `cbor:"2,keyasint"`
	Garbage []digest `cbor:"3,keyasint"`
	Ended   bool     `cbor:"4,keyasint"`
}

func prefix(agent digest) string     { return "c/" + Encode(agent) }
func folder(agent, id digest) string { return "b/" + Encode(agent) + "/" + Encode(id) + "/" }
func partKey(agent, id digest, part int) string {
	return fmt.Sprintf("%s%04d", folder(agent, id), part)
}

func (s *service) load(ctx context.Context, agent digest) (state, []byte, error) {
	raw, err := s.store.Get(ctx, prefix(agent))
	if errors.Is(err, replicastore.ErrMissing) {
		return state{}, nil, nil
	}
	if err != nil {
		return state{}, nil, ErrUnavailable
	}
	st, err := records.DecodeUnsigned[state](raw)
	if err != nil {
		return state{}, nil, ErrInvalid
	}
	return st, raw, nil
}
func (s *service) save(ctx context.Context, agent digest, old []byte, st state) error {
	return s.saveAt(ctx, agent, old, st, nil)
}

func (s *service) saveAt(ctx context.Context, agent digest, old []byte, st state, scanned *uint64) error {
	raw, err := records.Canonical(st)
	if err != nil {
		return ErrInvalid
	}
	if scanned != nil {
		err = s.store.CASAt(ctx, prefix(agent), raw, *scanned)
	} else {
		err = s.store.CAS(ctx, prefix(agent), old, raw)
	}
	if err != nil {
		if errors.Is(err, replicastore.ErrConflict) {
			return ErrConflict
		}
		return ErrUnavailable
	}
	return nil
}
func (s *service) read(ctx context.Context, agent digest, b object, i int) ([]byte, error) {
	content, err := s.store.Get(ctx, partKey(agent, b.ID, i))
	if err != nil {
		return nil, ErrUnavailable
	}
	if b.length(i) != len(content) {
		return nil, ErrInvalid
	}
	return content, nil
}
func (s *service) complete(ctx context.Context, agent digest, b object) error {
	sum := sha256.New()
	for i := range b.parts() {
		part, err := s.read(ctx, agent, b, i)
		if err != nil {
			return err
		}
		sum.Write(part)
	}
	if !bytes.Equal(sum.Sum(nil), b.Sum[:]) {
		return ErrInvalid
	}
	return nil
}

func catalogEntry(entry replicastore.Entry) (digest, state, error) {
	id, err := Decode(strings.TrimPrefix(entry.Key, "c/"))
	if err != nil {
		return digest{}, state{}, ErrInvalid
	}
	st, err := records.DecodeUnsigned[state](entry.Value)
	if err != nil {
		return digest{}, state{}, ErrInvalid
	}
	return id, st, nil
}

// Keep discovery and admission on the same live-catalog limit. Permanent
// tombstones may span many pages and must not consume discovery slots.
func (s *service) active(ctx context.Context) ([]string, error) {
	var ids []string
	after := ""
	for {
		entries, err := s.store.Page(ctx, "c/", after)
		if err != nil {
			return nil, ErrUnavailable
		}
		if len(entries) == 0 {
			return ids, nil
		}
		for _, entry := range entries {
			after = entry.Key
			id, st, err := catalogEntry(entry)
			if err != nil {
				return nil, err
			}
			if st.Ended || len(st.Head.Signed) == 0 {
				continue
			}
			c, err := st.Head.verify(s.owner, id)
			if err != nil {
				return nil, err
			}
			if s.now().Before(time.Unix(c.Expires, 0).Add(grace)) {
				if len(ids) >= MaxItems {
					return nil, ErrQuota
				}
				ids = append(ids, Encode(id))
			}
		}
	}
}

func (s *service) call(ctx context.Context, writer digest, q request) (response, error) {
	var r response
	if writer == (digest{}) {
		return r, ErrDenied
	}
	if q.Op == "discover" {
		ids, err := s.active(ctx)
		return response{IDs: ids}, err
	}
	if q.Agent == (digest{}) {
		return r, ErrInvalid
	}
	// Keep staging and collection serialized on the current leader. Every
	// visible transition also compares the exact last durable state in Raft.
	if q.Op != "head" && q.Op != "read" {
		select {
		case s.gate <- struct{}{}:
			defer func() { <-s.gate }()
		case <-ctx.Done():
			return r, ctx.Err()
		}
	}
	st, old, err := s.load(ctx, q.Agent)
	if err != nil {
		return r, err
	}
	if st.Ended {
		return r, ErrMissing
	}
	var prev catalog
	if len(st.Head.Signed) > 0 {
		prev, err = st.Head.verify(s.owner, q.Agent)
		if err != nil {
			return r, err
		}
	}
	now := s.now()
	expired := prev.Revision > 0 && now.Unix() >= prev.Expires
	if expired && !now.Before(time.Unix(prev.Expires, 0).Add(grace)) {
		return r, ErrMissing
	}
	if q.Op == "head" {
		r.Head = st.Head
		return r, nil
	}
	if q.Base != st.Head.hash() {
		return r, ErrConflict
	}
	if q.Op == "read" {
		b, ok := prev.find(q.Blob.ID)
		if !ok || b.length(q.Part) < 0 {
			return r, ErrMissing
		}
		r.Content, err = s.read(ctx, q.Agent, b, q.Part)
		return r, err
	}
	if prev.Revision > 0 && writer != prev.Writer && q.Op != "recover" {
		return r, ErrDenied
	}
	if expired && q.Op != "renew" && q.Op != "erase" && q.Op != "recover" {
		return r, ErrDenied
	}
	u := st.Upload
	var scanned *uint64
	// A replacement leader or a busy collector may not yet have swept a
	// timed-out upload. Retire it in the same commit as the next operation.
	if u.Until != 0 && u.Until <= now.Unix() && q.Op != "part" && q.Op != "abort" {
		st.Garbage = append(st.Garbage, u.Blob.ID)
		st.Upload = pending{}
		u = pending{}
	}
	switch q.Op {
	case "begin":
		if prev.Revision == 0 || !q.Blob.valid() || q.Blob.Sum != (digest{}) || q.Blob.Size > s.quota {
			return r, ErrInvalid
		}
		if _, ok := prev.find(q.Blob.ID); ok || slices.Contains(st.Garbage, q.Blob.ID) {
			return r, ErrConflict
		}
		if u.Until != 0 {
			if u.Writer == writer && u.Blob == q.Blob && u.Until > now.Unix() {
				return r, nil
			}
			return r, ErrConflict
		}
		if len(st.Garbage) >= retirementLimit {
			return r, ErrQuota
		}
		st.Upload = pending{Writer: writer, Blob: q.Blob, Until: now.Add(10 * time.Minute).Unix()}
	case "part":
		if u.Writer != writer || u.Until <= now.Unix() || u.Blob != q.Blob || u.Blob.length(q.Part) != len(q.Content) {
			return r, ErrDenied
		}
		key := partKey(q.Agent, u.Blob.ID, q.Part)
		// An RPC can outlive its leader. Fence it against the exact upload
		// state in the same log entry as the chunk change.
		err := s.store.CASIf(ctx, key, nil, q.Content, prefix(q.Agent), old)
		if errors.Is(err, replicastore.ErrConflict) {
			have, e := s.store.Get(ctx, key)
			if e != nil && !errors.Is(e, replicastore.ErrMissing) {
				return r, ErrUnavailable
			}
			if e == nil && bytes.Equal(have, q.Content) {
				_, current, e := s.load(ctx, q.Agent)
				if e != nil {
					return r, e
				}
				if bytes.Equal(old, current) {
					return r, nil
				}
			}
			return r, ErrConflict
		}
		if err != nil {
			return r, ErrUnavailable
		}
		return r, nil
	case "abort":
		if u.Writer != writer || q.Blob.ID != u.Blob.ID {
			return r, ErrDenied
		}
		st.Garbage = append(st.Garbage, u.Blob.ID)
		st.Upload = pending{}
	case "commit", "renew", "handoff", "recover", "erase":
		next, err := q.Next.verify(s.owner, q.Agent)
		if err != nil {
			return r, err
		}
		if next.Previous != q.Base || next.Revision != prev.Revision+1 {
			return r, ErrConflict
		}
		// After a downgrade the owner must still be able to recover and
		// delete data incrementally, even if one deletion cannot restore quota.
		if n := next.total(); n > s.quota && q.Op != "recover" && q.Op != "handoff" && !(q.Op == "commit" && n < prev.total()) {
			return r, ErrQuota
		}
		if next.Expires > now.Add(MaxLifetime).Unix() {
			return r, ErrDenied
		}
		if q.Op != "handoff" && next.Writer != writer {
			return r, ErrDenied
		}
		if q.Op != "commit" && u.Until != 0 && q.Op != "erase" && q.Op != "recover" {
			return r, ErrConflict
		}
		switch q.Op {
		case "renew":
			if next.Expires <= max(prev.Expires, now.Unix()) || !slices.Equal(prev.Objects, next.Objects) {
				return r, ErrDenied
			}
			if prev.Revision == 0 {
				// The leader-local gate cannot serialize admission against a
				// paused predecessor. Take the precondition before page one
				// and enforce it together with absence inside the Raft FSM.
				index, err := s.store.Applied()
				if err != nil {
					return r, ErrUnavailable
				}
				scanned = &index
				ids, err := s.active(ctx)
				if err != nil {
					return r, err
				}
				if len(ids) >= MaxItems {
					return r, ErrQuota
				}
			}
		case "handoff", "recover":
			if prev.Revision == 0 || next.Expires != prev.Expires || !slices.Equal(prev.Objects, next.Objects) || next.Writer == prev.Writer {
				return r, ErrDenied
			}
		case "erase":
			if prev.Revision == 0 || next.Expires != prev.Expires || len(next.Objects) != 0 {
				return r, ErrDenied
			}
			st.Ended = true
		case "commit":
			if prev.Revision == 0 || next.Expires != prev.Expires {
				return r, ErrDenied
			}
			added := 0
			for _, b := range next.Objects {
				if old, ok := prev.find(b.ID); ok {
					if old != b {
						return r, ErrDenied
					}
					continue
				}
				added++
				if added > 1 || u.Until <= now.Unix() || u.Writer != writer || b.ID != u.Blob.ID || b.Size != u.Blob.Size || b.File != u.Blob.File {
					return r, ErrDenied
				}
				if err := s.complete(ctx, q.Agent, b); err != nil {
					return r, err
				}
			}
			if (added == 0) != (u.Until == 0) || len(prev.Objects)+added-len(next.Objects) > 1 {
				return r, ErrDenied
			}
			completed := s.now().Unix()
			if completed >= prev.Expires || added > 0 && completed >= u.Until {
				return r, ErrDenied
			}
		}
		for _, b := range prev.Objects {
			if _, ok := next.find(b.ID); !ok {
				st.Garbage = append(st.Garbage, b.ID)
			}
		}
		if u.Until != 0 && q.Op != "commit" {
			st.Garbage = append(st.Garbage, u.Blob.ID)
		}
		st.Upload = pending{}
		st.Head = q.Next
		r.Head = q.Next
		if st.Ended {
			st.Head = record{}
		}
	default:
		return r, ErrInvalid
	}
	if q.Op == "commit" && len(st.Garbage) > retirementLimit {
		return response{}, ErrQuota
	}
	if err = s.saveAt(ctx, q.Agent, old, st, scanned); err != nil {
		return response{}, err
	}
	return r, nil
}

func (s *service) sweep(ctx context.Context) error {
	if !s.sweeper.TryLock() {
		return nil
	}
	defer s.sweeper.Unlock()
	// Scan the local projection only for hints. collect reads the current
	// state at quorum under the mutation gate before making any change.
	// After a timeout resume beyond the last attempted catalog, so a busy
	// prefix cannot indefinitely starve other tenants.
	var first error
	for {
		entries, err := s.store.LocalPage(ctx, "c/", s.after)
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			s.after = ""
			return first
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			s.after = entry.Key
			id, st, err := catalogEntry(entry)
			if err == nil {
				var due bool
				due, err = s.due(id, st)
				if err == nil && !due {
					continue
				}
			}
			if err == nil {
				select {
				case s.gate <- struct{}{}:
				case <-ctx.Done():
					return ctx.Err()
				}
				err = s.collect(ctx, id)
				<-s.gate
			}
			if err != nil && first == nil {
				first = err
			}
		}
	}
}

func (s *service) due(agent digest, st state) (bool, error) {
	if len(st.Garbage) > 0 {
		return true, nil
	}
	if st.Ended {
		return st.Upload.Until != 0 || len(st.Head.Signed) > 0, nil
	}
	now := s.now()
	if st.Upload.Until != 0 && st.Upload.Until <= now.Unix() {
		return true, nil
	}
	c, err := st.Head.verify(s.owner, agent)
	if err != nil {
		return false, err
	}
	return !now.Before(time.Unix(c.Expires, 0).Add(grace)), nil
}

func (s *service) collect(ctx context.Context, agent digest) error {
	st, raw, err := s.load(ctx, agent)
	if err != nil {
		return err
	}
	now := s.now()
	if !st.Ended && len(st.Head.Signed) > 0 {
		c, err := st.Head.verify(s.owner, agent)
		if err != nil {
			return err
		}
		if !now.Before(time.Unix(c.Expires, 0).Add(grace)) {
			for _, b := range c.Objects {
				st.Garbage = append(st.Garbage, b.ID)
			}
			st.Ended = true
		}
	}
	// Retain a minimal tombstone even for explicit erasures from earlier
	// versions, which retained their final signed catalog.
	if st.Ended {
		st.Head = record{}
	}
	if st.Upload.Until != 0 && (st.Ended || now.Unix() >= st.Upload.Until) {
		st.Garbage = append(st.Garbage, st.Upload.Blob.ID)
		st.Upload = pending{}
	}
	if len(st.Garbage) == 0 && !st.Ended {
		return nil
	}
	next, err := records.Canonical(st)
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, next) {
		if err = s.save(ctx, agent, raw, st); err != nil {
			return err
		}
		raw = next
	}
	if len(st.Garbage) == 0 {
		return nil
	}
	// Process one object per pass to bound the lock and work per tenant.
	path := folder(agent, st.Garbage[0])
	after := ""
	for {
		parts, err := s.store.Page(ctx, path, after)
		if err != nil {
			return err
		}
		if len(parts) == 0 {
			break
		}
		for _, part := range parts {
			if err = s.store.CASIf(ctx, part.Key, part.Value, nil, prefix(agent), raw); err != nil {
				return err
			}
			after = part.Key
		}
	}
	st.Garbage = st.Garbage[1:]
	return s.save(ctx, agent, raw, st)
}
