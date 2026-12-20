//go:build (darwin && cgo) || linux

package agentstore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/replicastore"
	"bunker.local/node/internal/storageauth"
)

// Issue a storage-only certificate with a disposable owner. The field numbers
// and binding match the binary grant consumed by the device.
func testAccess(t *testing.T) *storageauth.Access {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	return accessForOwner(t, key)
}

func accessForOwner(t *testing.T, key ed25519.PrivateKey) *storageauth.Access {
	t.Helper()
	a := &storageauth.Access{Owner: digest(key.Public().(ed25519.PublicKey))}
	t.Cleanup(a.Clear)
	rand.Read(a.Agent[:])
	rand.Read(a.Seed[:])
	rand.Read(a.Data[:])
	rand.Read(a.Local[:])
	writer := ed25519.NewKeyFromSeed(a.Seed[:])
	defer clear(writer)
	keys := sha256.New()
	keys.Write([]byte("bunker/storage/keys/v1\x00"))
	keys.Write(a.Data[:])
	keys.Write(a.Local[:])
	body, err := records.Canonical(map[uint64]any{
		1: "bunker/storage-writer", 2: 1, 3: "wasm", 4: a.Owner, 5: a.Agent,
		6: writer[ed25519.SeedSize:], 7: keys.Sum(nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.Certificate, err = records.Seal(key, body); err != nil {
		t.Fatal(err)
	}
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	return a
}

// Single-threaded, with the same missing-value and CAS semantics as a voter.
type memoryBackend struct {
	values       map[string][]byte
	offline      bool
	failDelete   bool
	fences       int
	interrupt    func()
	beforeCreate func()
	index        uint64
}

func (m *memoryBackend) Get(_ context.Context, key string) ([]byte, error) {
	m.fences++
	if m.offline {
		return nil, replicastore.ErrUnavailable
	}
	v, ok := m.values[key]
	if !ok {
		return nil, replicastore.ErrMissing
	}
	return bytes.Clone(v), nil
}

func (m *memoryBackend) Page(ctx context.Context, prefix, after string) ([]replicastore.Entry, error) {
	m.fences++
	return m.LocalPage(ctx, prefix, after)
}

func (m *memoryBackend) LocalPage(ctx context.Context, prefix, after string) ([]replicastore.Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if m.offline {
		return nil, replicastore.ErrUnavailable
	}
	var keys []string
	for k := range m.values {
		if strings.HasPrefix(k, prefix) && k > after {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	var page []replicastore.Entry
	for _, key := range keys[:min(len(keys), 128)] {
		page = append(page, replicastore.Entry{Key: key, Value: bytes.Clone(m.values[key])})
	}
	return page, nil
}

func (m *memoryBackend) CAS(ctx context.Context, key string, old, next []byte) error {
	return m.CASIf(ctx, key, old, next, "", nil)
}

func (m *memoryBackend) Applied() (uint64, error) {
	if m.offline {
		return 0, replicastore.ErrUnavailable
	}
	return m.index, nil
}

func (m *memoryBackend) CASAt(ctx context.Context, key string, next []byte, applied uint64) error {
	if m.beforeCreate != nil {
		callback := m.beforeCreate
		m.beforeCreate = nil
		callback()
	}
	if m.index != applied {
		m.index++
		return replicastore.ErrConflict
	}
	return m.CAS(ctx, key, nil, next)
}

func (m *memoryBackend) CASIf(_ context.Context, key string, old, next []byte, guard string, expected []byte) error {
	if m.interrupt != nil && strings.HasPrefix(key, "b/") {
		callback := m.interrupt
		m.interrupt = nil
		callback()
	}
	if m.offline || m.failDelete && next == nil {
		return replicastore.ErrUnavailable
	}
	m.index++
	if guard != "" && !bytes.Equal(m.values[guard], expected) {
		return replicastore.ErrConflict
	}
	current, ok := m.values[key]
	if ok != (old != nil) || !bytes.Equal(old, current) {
		return replicastore.ErrConflict
	}
	if next == nil {
		delete(m.values, key)
	} else {
		m.values[key] = bytes.Clone(next)
	}
	return nil
}

type serviceFixture struct {
	*service
	access *storageauth.Access
	mem    *memoryBackend
	clock  time.Time
	writer digest
	head   record
}

func newFixture(t *testing.T) *serviceFixture {
	t.Helper()
	f := &serviceFixture{access: testAccess(t), mem: &memoryBackend{values: make(map[string][]byte)}, clock: time.Unix(1750000000, 0), writer: digest{1}}
	f.service = &service{store: f.mem, owner: f.access.Owner, quota: Tier("minimal"), now: func() time.Time { return f.clock }, gate: make(chan struct{}, 1)}
	f.head = f.change(t, "renew", catalog{Revision: 1, Writer: f.writer, Expires: f.clock.Add(time.Hour).Unix(), Objects: []object{}}, nil)
	return f
}

func (f *serviceFixture) check(t *testing.T, q request, want error) response {
	t.Helper()
	q.Agent = f.access.Agent
	q.Base = f.head.hash()
	r, err := f.call(t.Context(), f.writer, q)
	if !errors.Is(err, want) {
		t.Fatalf("%s: got %v, want %v", q.Op, err, want)
	}
	return r
}

func (f *serviceFixture) change(t *testing.T, op string, c catalog, want error) record {
	t.Helper()
	names := make([]string, len(c.Objects))
	for i, b := range c.Objects {
		names[i] = Encode(b.ID)
	}
	next, err := sign(f.access, c, names)
	if err != nil {
		t.Fatal(err)
	}
	r := f.check(t, request{Op: op, Next: next}, want)
	if want == nil && !equalRecord(r.Head, next) {
		t.Fatal("did not return the signed revision")
	}
	return next
}

func (f *serviceFixture) successor(t *testing.T) catalog {
	t.Helper()
	c, err := f.head.verify(f.access.Owner, f.access.Agent)
	if err != nil {
		t.Fatal(err)
	}
	c.Revision++
	c.Previous = f.head.hash()
	return c
}

func TestCatalogProtection(t *testing.T) {
	a := testAccess(t)
	b := object{ID: digest{5}, Size: 7, Sum: digest{6}}
	c := catalog{Writer: digest{1}, Revision: 1, Expires: 1750000000, Objects: []object{b}}
	name := "private-name.db"
	r, err := sign(a, c, []string{name})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(r.Signed, []byte(name)) {
		t.Fatal("exposed name")
	}
	got, err := r.verify(a.Owner, a.Agent)
	if err != nil {
		t.Fatal(err)
	}
	names, err := got.names(a)
	if err != nil || !slices.Equal(names, []string{name}) {
		t.Fatalf("invalid names: %v", err)
	}
	got.Revision++
	if _, err := got.names(a); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted replayed index")
	}
	for _, scope := range [][2]digest{{digest{1}, a.Agent}, {a.Owner, digest{2}}} {
		if _, err := r.verify(scope[0], scope[1]); !errors.Is(err, ErrInvalid) {
			t.Fatal("accepted wrong scope")
		}
	}
	for _, raw := range [][]byte{r.Cert, r.Signed} {
		raw[len(raw)-1] ^= 1
		if _, err := r.verify(a.Owner, a.Agent); !errors.Is(err, ErrInvalid) {
			t.Fatal("accepted modified signature")
		}
		raw[len(raw)-1] ^= 1
	}
	for _, name := range []string{"", "..", "../escape", strings.Repeat("x", MaxName+1)} {
		bad, err := sign(a, c, []string{name})
		if err != nil {
			t.Fatal(err)
		}
		checked, err := bad.verify(a.Owner, a.Agent)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := checked.names(a); !errors.Is(err, ErrInvalid) {
			t.Fatal("accepted invalid item name")
		}
	}
	secret := []byte("private")
	encrypted, err := encrypt(a, secret, b.ID, 0, b.Size)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := decrypt(a, encrypted, b.ID, 0, b.Size)
	if err != nil || !bytes.Equal(plain, secret) {
		t.Fatal("ciphertext round trip failed")
	}
	other := *a
	other.Agent[0] ^= 1
	for _, change := range []struct {
		access *storageauth.Access
		id     digest
		part   uint64
		size   int64
	}{{&other, b.ID, 0, b.Size}, {a, digest{4}, 0, b.Size}, {a, b.ID, 1, b.Size}, {a, b.ID, 0, b.Size + 1}} {
		if _, err := decrypt(change.access, encrypted, change.id, change.part, change.size); !errors.Is(err, ErrInvalid) {
			t.Fatal("accepted substituted ciphertext")
		}
	}
	encrypted[0] ^= 1
	if _, err := decrypt(a, encrypted, b.ID, 0, b.Size); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted modified ciphertext")
	}
}

func TestCatalogWriterFence(t *testing.T) {
	f := newFixture(t)
	c := f.successor(t)
	c.Expires++
	wrong, err := sign(testAccess(t), c, []string{})
	if err != nil {
		t.Fatal(err)
	}
	f.check(t, request{Op: "renew", Next: wrong}, ErrInvalid)
	f.check(t, request{Op: "renew", Next: f.head}, ErrConflict)
	c.Previous = digest{3}
	f.change(t, "renew", c, ErrConflict)
	c = f.successor(t)
	c.Writer = digest{2}
	prior := f.head
	f.head = f.change(t, "handoff", c, nil)
	if _, err := f.call(t.Context(), f.writer, request{Agent: f.access.Agent, Op: "handoff", Base: prior.hash(), Next: f.head}); !errors.Is(err, ErrConflict) {
		t.Fatal("accepted stale base")
	}
	next := f.successor(t)
	next.Expires++
	f.change(t, "renew", next, ErrDenied)
	f.check(t, request{Op: "begin", Blob: object{ID: digest{4}}}, ErrDenied)
	f.writer = c.Writer
	f.head = f.change(t, "renew", next, nil)
	f.writer = digest{3}
	replacement := f.successor(t)
	replacement.Writer = f.writer
	f.change(t, "handoff", replacement, ErrDenied)
	f.head = f.change(t, "recover", replacement, nil)
	f.writer = c.Writer
	f.check(t, request{Op: "begin", Blob: object{ID: digest{4}}}, ErrDenied)
}

// Stage without publishing, as a client might before disconnecting.
func (f *serviceFixture) stage(t *testing.T, id byte, plain []byte) (object, [][]byte) {
	t.Helper()
	b := object{ID: digest{id}, Size: int64(len(plain))}
	begin := request{Op: "begin", Blob: b}
	f.check(t, begin, nil)
	f.check(t, begin, nil)
	f.check(t, request{Op: "read", Blob: b}, ErrMissing)
	parts := make([][]byte, b.parts())
	h := sha256.New()
	for i := range b.parts() {
		part, err := encrypt(f.access, plain[i*chunkSize:min(len(plain), (i+1)*chunkSize)], b.ID, uint64(i), b.Size)
		if err != nil {
			t.Fatal(err)
		}
		q := request{Op: "part", Blob: b, Part: i, Content: part}
		f.check(t, q, nil)
		f.check(t, q, nil)
		q.Content = bytes.Clone(part)
		q.Content[0] ^= 1
		f.check(t, q, ErrConflict)
		parts[i] = part
		h.Write(part)
	}
	copy(b.Sum[:], h.Sum(nil))
	return b, parts
}

func (f *serviceFixture) publish(t *testing.T) object {
	t.Helper()
	b, parts := f.stage(t, 5, bytes.Repeat([]byte{7}, chunkSize+1))
	next := f.successor(t)
	next.Objects = []object{b}
	next.Objects[0].Sum[0] ^= 1
	f.change(t, "commit", next, ErrInvalid)
	next.Objects[0] = b
	f.head = f.change(t, "commit", next, nil)
	for i, part := range parts {
		r := f.check(t, request{Op: "read", Blob: b, Part: i}, nil)
		if !bytes.Equal(part, r.Content) {
			t.Fatal("incorrect published part")
		}
	}
	return b
}

func TestCatalogRetention(t *testing.T) {
	for _, days := range []int{29, 31} {
		t.Run(map[int]string{29: "renew", 31: "expire"}[days], func(t *testing.T) {
			f := newFixture(t)
			original := f.head
			b := f.publish(t)
			next := f.successor(t)
			f.clock = time.Unix(next.Expires, 0).Add(time.Duration(days) * 24 * time.Hour)
			next.Expires = f.clock.Add(time.Hour).Unix()
			ids := f.check(t, request{Op: "discover"}, nil).IDs
			if days == 29 {
				if !slices.Equal(ids, []string{Encode(f.access.Agent)}) {
					t.Fatal("missing grace entry")
				}
				f.check(t, request{Op: "read", Blob: b}, nil)
				f.check(t, request{Op: "begin", Blob: object{ID: digest{7}}}, ErrDenied)
				if err := f.sweep(t.Context()); err != nil {
					t.Fatal(err)
				}
				f.head = f.change(t, "renew", next, nil)
				f.check(t, request{Op: "read", Blob: b, Part: 1}, nil)
				return
			}
			if len(ids) != 0 {
				t.Fatal("expired catalog still discoverable")
			}
			f.change(t, "renew", next, ErrMissing)
			f.check(t, request{Op: "read", Blob: b}, ErrMissing)
			for range 2 {
				if err := f.sweep(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			st, _, err := f.load(t.Context(), f.access.Agent)
			if err != nil || !st.Ended || len(st.Head.Signed) != 0 || len(st.Garbage) != 0 || len(f.mem.values) != 1 {
				t.Fatal("expiry did not retain only a tombstone")
			}
			f.head = record{}
			f.check(t, request{Op: "renew", Next: original}, ErrMissing)
		})
	}
}

func TestCatalogLimits(t *testing.T) {
	for name, want := range map[string]int64{"minimal": 1 << 30, "standard": 5 << 30, "performance": 20 << 30, "": 0} {
		if Tier(name) != want {
			t.Fatalf("incorrect tier %q", name)
		}
	}
	for _, file := range []bool{false, true} {
		b := object{ID: digest{1}, File: file, Size: MaxValue}
		if file {
			b.Size = MaxFile
		}
		if !b.valid() {
			t.Fatal("rejected maximum size")
		}
		b.Size++
		if b.valid() {
			t.Fatal("allowed oversized object")
		}
	}
	f := newFixture(t)
	// Seed the signed metadata for a full tier without materializing a GiB.
	c := f.successor(t)
	for left := f.quota; left > 0; left -= MaxFile {
		c.Objects = append(c.Objects, object{ID: digest{byte(len(c.Objects) + 1)}, Size: min(left, MaxFile), File: true, Sum: digest{2}})
	}
	names := make([]string, len(c.Objects))
	for i, b := range c.Objects {
		names[i] = Encode(b.ID)
	}
	head, err := sign(f.access, c, names)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := f.load(t.Context(), f.access.Agent)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.save(t.Context(), f.access.Agent, raw, state{Head: head}); err != nil {
		t.Fatal(err)
	}
	f.head = head
	next := f.successor(t)
	next.Expires++
	f.head = f.change(t, "renew", next, nil)
	extra, _ := f.stage(t, 32, []byte{3})
	next = f.successor(t)
	next.Objects = append(next.Objects, extra)
	f.change(t, "commit", next, ErrQuota)
	if !equalRecord(f.check(t, request{Op: "head"}, nil).Head, f.head) {
		t.Fatal("over-quota write changed the catalog")
	}
}

func TestCatalogInterruptedUpload(t *testing.T) {
	f := newFixture(t)
	active := f.publish(t)
	staged, _ := f.stage(t, 6, []byte("abandoned"))
	f.mem.offline = true
	for _, op := range []string{"discover", "head", "read", "begin", "commit"} {
		f.check(t, request{Op: op, Blob: active}, ErrUnavailable)
	}
	f.mem.offline = false
	f.clock = f.clock.Add(11 * time.Minute)
	next := f.successor(t)
	next.Objects = append(next.Objects, staged)
	f.change(t, "commit", next, ErrDenied)
	f.mem.failDelete = true
	if err := f.sweep(t.Context()); !errors.Is(err, replicastore.ErrUnavailable) {
		t.Fatalf("delete: %v", err)
	}
	st, _, err := f.load(t.Context(), f.access.Agent)
	if err != nil || st.Upload != (pending{}) || !slices.Equal(st.Garbage, []digest{staged.ID}) {
		t.Fatal("lost pending cleanup")
	}
	f.mem.failDelete = false
	// A replacement leader resumes using only the durable state.
	f.service = &service{store: f.mem, owner: f.access.Owner, quota: f.quota, now: f.now, gate: make(chan struct{}, 1)}
	if err := f.sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.mem.values[partKey(f.access.Agent, staged.ID, 0)]; ok {
		t.Fatal("orphaned chunk")
	}
	f.check(t, request{Op: "read", Blob: active}, nil)
	f.check(t, request{Op: "read", Blob: staged}, ErrMissing)
	next = f.successor(t)
	next.Objects = []object{}
	f.head = f.change(t, "erase", next, nil)
	f.check(t, request{Op: "head"}, ErrMissing)
	if err := f.sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(f.mem.values) != 1 {
		t.Fatal("erasure left blobs behind")
	}
}

func TestCatalogLatePart(t *testing.T) {
	f := newFixture(t)
	b := object{ID: digest{5}, Size: 1}
	f.check(t, request{Op: "begin", Blob: b}, nil)
	next, err := sign(f.access, f.successor(t), []string{})
	if err != nil {
		t.Fatal(err)
	}
	// A paused request resumes after another leader has erased the agent
	// and finished collecting the upload. Its original gate is process-local.
	f.mem.interrupt = func() {
		other := &service{store: f.mem, owner: f.owner, quota: f.quota, now: f.now, gate: make(chan struct{}, 1)}
		q := request{Op: "erase", Agent: f.access.Agent, Base: f.head.hash(), Next: next}
		if _, err := other.call(t.Context(), f.writer, q); err != nil {
			t.Fatal(err)
		}
		if err := other.sweep(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	f.check(t, request{Op: "part", Blob: b, Content: make([]byte, b.length(0))}, ErrConflict)
	if len(f.mem.values) != 1 {
		t.Fatal("late upload escaped garbage collection")
	}
}

func TestCatalogQueuePressure(t *testing.T) {
	f := newFixture(t)
	f.publish(t)
	st, raw, err := f.load(t.Context(), f.access.Agent)
	if err != nil {
		t.Fatal(err)
	}
	for i := range retirementLimit {
		st.Garbage = append(st.Garbage, digest{9, byte(i), byte(i >> 8)})
	}
	if err := f.save(t.Context(), f.access.Agent, raw, st); err != nil {
		t.Fatal(err)
	}
	upload := object{ID: digest{6}}
	f.check(t, request{Op: "begin", Blob: upload}, ErrQuota)
	// Previously a full queue could coexist with a pending upload. A
	// replacement writer must be able to recover and erase that state.
	st, raw, err = f.load(t.Context(), f.access.Agent)
	if err != nil {
		t.Fatal(err)
	}
	st.Upload = pending{Writer: f.writer, Blob: upload, Until: f.clock.Add(time.Minute).Unix()}
	if err := f.save(t.Context(), f.access.Agent, raw, st); err != nil {
		t.Fatal(err)
	}
	next := f.successor(t)
	f.writer = digest{2}
	next.Writer = f.writer
	f.head = f.change(t, "recover", next, nil)
	next = f.successor(t)
	next.Objects = []object{}
	f.head = f.change(t, "erase", next, nil)
	st, _, err = f.load(t.Context(), f.access.Agent)
	if err != nil || !st.Ended || len(st.Head.Signed) != 0 || len(st.Garbage) != retirementLimit+2 {
		t.Fatal("lost cleanup on erase")
	}
}

func TestCatalogReplaceExpiredStage(t *testing.T) {
	f := newFixture(t)
	orphan, _ := f.stage(t, 5, []byte("abandoned"))
	f.clock = f.clock.Add(11 * time.Minute)
	live, _ := f.stage(t, 6, []byte("current"))
	if err := f.sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.mem.values[partKey(f.access.Agent, orphan.ID, 0)]; ok {
		t.Fatal("stale upload survived")
	}
	next := f.successor(t)
	next.Objects = []object{live}
	f.head = f.change(t, "commit", next, nil)
	f.check(t, request{Op: "read", Blob: live}, nil)
}

func TestCatalogDowngrade(t *testing.T) {
	f := newFixture(t)
	f.publish(t)
	other, _ := f.stage(t, 6, []byte("second"))
	c := f.successor(t)
	c.Objects = append(c.Objects, other)
	f.head = f.change(t, "commit", c, nil)
	f.quota = 1
	c = f.successor(t)
	c.Expires++
	f.change(t, "renew", c, ErrQuota)
	c = f.successor(t)
	c.Objects = c.Objects[1:]
	f.head = f.change(t, "commit", c, nil)
	f.check(t, request{Op: "read", Blob: other}, nil)
}

func TestCatalogSweepPages(t *testing.T) {
	f := newFixture(t)
	ended, err := records.Canonical(state{Ended: true})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 256 {
		f.mem.values[prefix(digest{1, byte(i)})] = ended
	}
	f.mem.fences = 0
	if err := f.sweep(t.Context()); err != nil || f.mem.fences != 0 {
		t.Fatal("idle sweep wrote to consensus", err)
	}
	if ids := f.check(t, request{Op: "discover"}, nil).IDs; !slices.Equal(ids, []string{Encode(f.access.Agent)}) {
		t.Fatal("tombstones blocked discovery")
	}
	// A damaged entry must not block cleanup of all subsequent tenants.
	f.mem.values["c/!"] = []byte("broken")
	f.clock = f.clock.Add(31 * 24 * time.Hour)
	if err := f.sweep(t.Context()); !errors.Is(err, ErrInvalid) {
		t.Fatal("expected invalid record")
	}
	if !bytes.Equal(f.mem.values[prefix(f.access.Agent)], ended) {
		t.Fatal("catalog not expired beyond malformed entry")
	}
}

func TestCatalogAdmission(t *testing.T) {
	f := newFixture(t)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	f.access = accessForOwner(t, key)
	f.owner = f.access.Owner
	f.head = record{}
	clear(f.mem.values)
	initial := catalog{Writer: f.writer, Revision: 1, Expires: f.clock.Add(time.Hour).Unix(), Objects: []object{}}
	var retired string
	for range MaxItems {
		a := accessForOwner(t, key)
		head, err := sign(a, initial, []string{})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.save(t.Context(), a.Agent, nil, state{Head: head}); err != nil {
			t.Fatal(err)
		}
		retired = prefix(a.Agent)
	}
	f.change(t, "renew", initial, ErrQuota)
	ended, err := records.Canonical(state{Ended: true})
	if err != nil {
		t.Fatal(err)
	}
	f.mem.values[retired] = ended
	f.head = f.change(t, "renew", initial, nil)
}

func TestCatalogCreationAcrossLeaders(t *testing.T) {
	_, owner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(owner)
	f := newFixture(t)
	f.access = accessForOwner(t, owner)
	f.owner = f.access.Owner
	f.head = record{}
	clear(f.mem.values)
	other := accessForOwner(t, owner)
	initial := catalog{Writer: f.writer, Revision: 1, Expires: f.clock.Add(time.Hour).Unix(), Objects: []object{}}
	signed, err := sign(other, initial, []string{})
	if err != nil {
		t.Fatal(err)
	}
	f.mem.beforeCreate = func() {
		successor := &service{store: f.mem, owner: f.owner, quota: f.quota, now: f.now, gate: make(chan struct{}, 1)}
		q := request{Op: "renew", Agent: other.Agent, Next: signed}
		if _, err := successor.call(t.Context(), f.writer, q); err != nil {
			t.Fatal(err)
		}
	}
	f.change(t, "renew", initial, ErrConflict)
	if got := f.check(t, request{Op: "discover"}, nil).IDs; !slices.Equal(got, []string{Encode(other.Agent)}) {
		t.Fatal("stale scan admitted an agent")
	}
	f.head = f.change(t, "renew", initial, nil)
}

func TestCatalogCollectionAcrossLeaders(t *testing.T) {
	f := newFixture(t)
	blob, parts := f.stage(t, 5, make([]byte, chunkSize+1))
	f.check(t, request{Op: "abort", Blob: blob}, nil)
	first := f.service
	f.mem.interrupt = func() {
		// Pause just before deleting the second part. The successor
		// resumes cleanup after the already committed first deletion.
		f.mem.interrupt = func() {
			if _, ok := f.mem.values[partKey(f.access.Agent, blob.ID, 0)]; ok {
				t.Fatal("first deletion lost")
			}
			f.service = &service{store: f.mem, owner: f.owner, quota: f.quota, now: f.now, gate: make(chan struct{}, 1)}
			if err := f.sweep(t.Context()); err != nil {
				t.Fatal(err)
			}
			// Restage the exact same ciphertext at the same keys. A stale
			// delete that compared only the part bytes would now match.
			stage := blob
			stage.Sum = digest{}
			f.check(t, request{Op: "begin", Blob: stage}, nil)
			for i, part := range parts {
				f.check(t, request{Op: "part", Blob: stage, Part: i, Content: part}, nil)
			}
			c := f.successor(t)
			c.Objects = []object{blob}
			f.head = f.change(t, "commit", c, nil)
		}
	}
	if err := first.sweep(t.Context()); !errors.Is(err, replicastore.ErrConflict) {
		t.Fatal("stale collection", err)
	}
	if err := f.sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	for i, part := range parts {
		if got := f.check(t, request{Op: "read", Blob: blob, Part: i}, nil); !bytes.Equal(got.Content, part) {
			t.Fatal("stale collector deleted live data")
		}
	}
}
