package release

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
)

const issued = 1_800_000_000

type fixture struct {
	plan                manifest.Plan
	review              Review
	key                 ed25519.PrivateKey
	data, raw, envelope []byte
	pin                 Pin
	record              body
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../../" + name)
	must(t, err)
	return raw
}

func canonical(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := records.Canonical(value)
	must(t, err)
	return raw
}

func seal(t *testing.T, key ed25519.PrivateKey, raw []byte) []byte {
	t.Helper()
	signed, err := records.Seal(key, raw)
	must(t, err)
	return signed
}

func owner(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func (f *fixture) approve(t *testing.T) {
	t.Helper()
	raw, err := ForReview(t.Context(), f.plan, f.review, f.data)
	must(t, err)
	f.raw = raw
	f.envelope = seal(t, f.key, raw)
	f.pin = Pin{Network: f.plan.Network.Alias, Owner: f.review.Owner, Agent: f.review.Agent, Generation: f.review.Generation, Digest: sha256.Sum256(raw)}
	f.record, err = records.OpenTyped[body](f.envelope, f.pin.Owner[:])
	must(t, err)
}

// Synthetic component-shaped bytes exercise integrity only. The isolated
// validator, build evidence and a live lease are separate requirements.
func makeFixture(t *testing.T, size int) fixture {
	t.Helper()
	p, err := manifest.ParseYAML(read(t, "paper-index.yaml"))
	must(t, err)
	f := fixture{plan: p, key: owner(1), data: make([]byte, size)}
	f.review = Review{
		Owner: [32]byte(f.key.Public().(ed25519.PublicKey)), Agent: sha256.Sum256([]byte("test agent")),
		Evidence: sha256.Sum256([]byte("evidence commitment")), Generation: 1,
		Issued: issued, Expires: issued + 60,
	}
	for i := range f.data {
		f.data[i] = byte(i*7 + i/16384)
	}
	copy(f.data, "\x00asm\x0d\x00\x01\x00")
	f.approve(t)
	return f
}

func (f fixture) verified(t *testing.T) Verified {
	t.Helper()
	v, err := Verify(t.Context(), f.plan, f.pin, f.envelope, time.Unix(f.review.Issued, 0))
	must(t, err)
	return v
}

func deny(t *testing.T, p manifest.Plan, pin Pin, wire []byte, now time.Time) {
	t.Helper()
	v, err := Verify(t.Context(), p, pin, wire, now)
	if !errors.Is(err, ErrInvalid) || !reflect.DeepEqual(v, Verified{}) {
		t.Fatalf("invalid release returned a value or unexpected error: %v", err)
	}
}

func invalid(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected release rejection, got %v", err)
	}
}

func TestCanonicalScopeAndPublicFixturePins(t *testing.T) {
	f := makeFixture(t, 16384+3)
	planBytes, err := hex.DecodeString(strings.TrimSpace(string(read(t, "tests/fixtures/plan.cbor.hex"))))
	must(t, err)
	world := sha256.Sum256(read(t, "agent.wit"))
	corpus := sha256.Sum256(read(t, "tests/fixtures/papers.tsv"))
	if hex.EncodeToString(world[:]) != witSHA || hex.EncodeToString(corpus[:]) != corpusSHA {
		t.Fatal("public WIT or corpus pin drift")
	}
	chunks := [][32]byte{sha256.Sum256(f.data[:16384]), sha256.Sum256(f.data[16384:])}
	wire := canonical(t, map[uint64]any{
		1: "bunker/public-release", 2: 1, 3: "research", 4: f.review.Owner, 5: f.review.Agent,
		6: 1, 7: [32]byte{}, 8: sha256.Sum256(planBytes), 9: f.review.Evidence, 10: sha256.Sum256(f.data),
		11: len(f.data), 12: chunks, 13: world, 14: corpus, 15: "paper-index", 16: "/research/paper-index/1",
		17: []string{"search", "document"}, 18: f.plan.Service.Limits, 19: issued, 20: issued + 60,
	})
	if !bytes.Equal(f.raw, wire) {
		t.Fatal("release payload differs from the public profile and wire IDs")
	}
	must(t, records.Verify(f.envelope, f.pin.Owner[:], wire))
	v := f.verified(t)
	if v.Pin() != f.pin || v.PlanDigest() != sha256.Sum256(planBytes) || v.Evidence() != f.review.Evidence ||
		v.Component() != sha256.Sum256(f.data) || v.Size() != uint32(len(f.data)) || !slices.Equal(v.Chunks(), chunks) ||
		v.Limits() != f.plan.Service.Limits || v.Issued() != issued || v.Expires() != issued+60 {
		t.Fatal("lost signed release field")
	}
	v.Chunks()[0][0] ^= 1
	f.plan.Network.PublicRoutes[0] = "changed"
	clear(f.envelope)
	must(t, v.CheckContent(f.data))
	if !slices.Equal(v.Chunks(), chunks) || v.record.Routes[0] != "search" {
		t.Fatal("verified release retained caller-owned state")
	}
}

func TestRejectResignedFieldChanges(t *testing.T) {
	f := makeFixture(t, 2*artifacts.ChunkSize+3)
	now := time.Unix(issued+5, 0)
	// The paper profile stays at 2 MiB in one-transfer chunks.
	oversize := make([][32]byte, MaxComponent/artifacts.ChunkSize+1)
	for i := range oversize {
		oversize[i] = [32]byte{1}
	}
	changes := map[string]func(*body){
		"domain":          func(b *body) { b.Domain = "bunker/public-release-v2" },
		"version":         func(b *body) { b.Version++ },
		"network":         func(b *body) { b.Network = "elsewhere" },
		"owner":           func(b *body) { b.Owner = [32]byte(owner(2).Public().(ed25519.PublicKey)) },
		"agent":           func(b *body) { b.Agent[0] ^= 1 },
		"generation":      func(b *body) { b.Generation++ },
		"previous":        func(b *body) { b.Previous = f.pin.Digest },
		"plan":            func(b *body) { b.Plan[0] ^= 1 },
		"evidence":        func(b *body) { b.Evidence = [32]byte{} },
		"component":       func(b *body) { b.Component = [32]byte{} },
		"size":            func(b *body) { b.Size = 7 },
		"chunks":          func(b *body) { b.Chunks[1] = [32]byte{} },
		"world":           func(b *body) { b.World[31] ^= 1 },
		"corpus":          func(b *body) { b.Corpus[0] ^= 1 },
		"name":            func(b *body) { b.Name = "alternate" },
		"protocol":        func(b *body) { b.Protocol += "/2" },
		"routes":          func(b *body) { slices.Reverse(b.Routes) },
		"limits/input":    func(b *body) { b.Limits.InputBytes++ },
		"limits/reply":    func(b *body) { b.Limits.ReplyBytes++ },
		"limits/memory":   func(b *body) { b.Limits.WasmMemoryBytes++ },
		"limits/state":    func(b *body) { b.Limits.StateBytes++ },
		"limits/effects":  func(b *body) { b.Limits.EffectsPerEvent++ },
		"limits/fuel":     func(b *body) { b.Limits.FuelPerEvent = 1<<53 + 1 },
		"limits/wall":     func(b *body) { b.Limits.WallMS++ },
		"limits/parallel": func(b *body) { b.Limits.ParallelEvents++ },
		"issued":          func(b *body) { b.Issued = 0 },
		"expires":         func(b *body) { b.Expires = b.Issued },
		"negative":        func(b *body) { b.Issued = math.MinInt64 },
		"too-long":        func(b *body) { b.Expires = b.Issued + int64(f.plan.Placement.DurationSeconds) + 1 },
		"oversize":        func(b *body) { b.Size, b.Chunks = MaxComponent+1, oversize },
		"overflow-size":   func(b *body) { b.Size = math.MaxUint32 },
		"missing-chunk":   func(b *body) { b.Chunks = b.Chunks[:2] },
		"extra-chunk":     func(b *body) { b.Chunks = append(b.Chunks, b.Chunks[0]) },
		"no-chunks":       func(b *body) { b.Chunks = nil },
	}
	for name, mutate := range changes {
		t.Run(name, func(t *testing.T) {
			b := f.record
			b.Chunks = slices.Clone(b.Chunks)
			b.Routes = slices.Clone(b.Routes)
			mutate(&b)
			raw := canonical(t, b)
			wire := seal(t, f.key, raw)
			deny(t, f.plan, f.pin, wire, now)
			// A replacement digest must not bypass schema and scope checks.
			pin := f.pin
			pin.Digest = sha256.Sum256(raw)
			deny(t, f.plan, pin, wire, now)
		})
	}
}

func TestPinSubstitutionStaleGenerationAndFork(t *testing.T) {
	first := makeFixture(t, 61)
	now := time.Unix(issued, 0)
	next := first
	next.review.Generation++
	next.review.Previous = first.pin.Digest
	next.approve(t)
	current := next.verified(t)
	old := first.verified(t)
	deny(t, next.plan, next.pin, first.envelope, now)
	deny(t, first.plan, first.pin, next.envelope, now)
	invalid(t, old.Valid(next.pin, now))
	invalid(t, current.Valid(first.pin, now))
	// An approved fork can be valid under its own pin. Reuse under a
	// different trusted predecessor or release ID is forbidden.
	for _, mutate := range []func(*fixture){
		func(f *fixture) { f.review.Previous[31] ^= 1 },
		func(f *fixture) { f.review.Evidence[0] ^= 1 },
		func(f *fixture) { f.review.Expires++ },
		func(f *fixture) { f.data = bytes.Clone(f.data); f.data[8] ^= 1 },
	} {
		fork := next
		mutate(&fork)
		fork.approve(t)
		fork.verified(t)
		deny(t, next.plan, next.pin, fork.envelope, now)
		invalid(t, current.Valid(fork.pin, now))
	}
	for _, mutate := range []func(*Pin){
		func(pin *Pin) { pin.Owner = [32]byte(owner(2).Public().(ed25519.PublicKey)) },
		func(pin *Pin) { pin.Owner = [32]byte{1} },
		func(pin *Pin) { pin.Network = "elsewhere" },
		func(pin *Pin) { pin.Agent[0] ^= 1 },
		func(pin *Pin) { pin.Generation++ },
		func(pin *Pin) { pin.Digest = [32]byte{} },
		func(pin *Pin) { pin.Digest = sha256.Sum256(next.envelope) },
	} {
		pin := next.pin
		mutate(&pin)
		deny(t, next.plan, pin, next.envelope, now)
		invalid(t, current.Valid(pin, now))
	}
	other := owner(3)
	substituted := seal(t, other, next.raw)
	deny(t, next.plan, next.pin, substituted, now)
	pin := next.pin
	pin.Owner = [32]byte(other.Public().(ed25519.PublicKey))
	deny(t, next.plan, pin, substituted, now)
	changed := next.plan
	changed.Author.Policy = "other-policy"
	must(t, changed.Validate())
	deny(t, changed, next.pin, next.envelope, now)
}

func TestReviewAndVerifyRequireSupportedScope(t *testing.T) {
	f := makeFixture(t, 512)
	for _, mutate := range []func(*manifest.Plan){
		func(p *manifest.Plan) { p.Author.RequestableEffects = []string{"build", "start-service"} },
		func(p *manifest.Plan) { p.Author.RequestableEffects = []string{} },
		func(p *manifest.Plan) { p.Service.Limits.FuelPerEvent++ },
		func(p *manifest.Plan) { p.Build.Source = "./other" },
		func(p *manifest.Plan) { p.Network.PublicRoutes = []string{"document", "search"} },
	} {
		p := f.plan
		mutate(&p)
		normalized, err := p.Canonical()
		must(t, err)
		raw, err := ForReview(t.Context(), p, f.review, f.data)
		invalid(t, err)
		if raw != nil {
			t.Fatal("unsupported plan produced a review")
		}
		b := f.record
		b.Plan = sha256.Sum256(normalized)
		b.Limits = p.Service.Limits
		b.Routes = p.Network.PublicRoutes
		bodyBytes := canonical(t, b)
		pin := f.pin
		pin.Digest = sha256.Sum256(bodyBytes)
		deny(t, p, pin, seal(t, f.key, bodyBytes), time.Unix(issued, 0))
	}
	p := f.plan
	p.Service.Capabilities = []string{"network"}
	_, err := ForReview(t.Context(), p, f.review, f.data)
	invalid(t, err)
	deny(t, p, f.pin, f.envelope, time.Unix(issued, 0))
	for _, data := range [][]byte{nil, f.data[:7], make([]byte, 8), append(bytes.Clone(f.data), make([]byte, MaxComponent+1-len(f.data))...)} {
		_, err := ForReview(t.Context(), f.plan, f.review, data)
		invalid(t, err)
	}
}

func TestReviewBoundaryConditions(t *testing.T) {
	f := makeFixture(t, 8)
	for _, mutate := range []func(*Review){
		func(r *Review) { r.Owner = [32]byte{} },
		func(r *Review) { r.Owner = [32]byte{1} },
		func(r *Review) { r.Owner = [32]byte(bytes.Repeat([]byte{255}, 32)) },
		func(r *Review) { r.Agent = [32]byte{} },
		func(r *Review) { r.Evidence = [32]byte{} },
		func(r *Review) { r.Generation = 0 },
		func(r *Review) { r.Generation = 2 },
		func(r *Review) { r.Previous[0] = 1 },
		func(r *Review) { r.Generation = math.MaxInt64 + 1; r.Previous[0] = 1 },
		func(r *Review) { r.Issued = 0; r.Expires = 1 },
		func(r *Review) { r.Expires = r.Issued - 1 },
		func(r *Review) { r.Expires = r.Issued + int64(f.plan.Placement.DurationSeconds) + 1 },
		func(r *Review) { r.Expires = math.MaxInt64/1000 + 1; r.Issued = r.Expires - 1 },
	} {
		r := f.review
		mutate(&r)
		_, err := ForReview(t.Context(), f.plan, r, f.data)
		invalid(t, err)
		// Network input can bypass ForReview. Even a matching local pin
		// cannot waive the invariants on untrusted signed metadata.
		b := f.record
		b.Owner, b.Agent, b.Generation = r.Owner, r.Agent, r.Generation
		b.Previous, b.Evidence, b.Issued, b.Expires = r.Previous, r.Evidence, r.Issued, r.Expires
		raw := canonical(t, b)
		pin := Pin{Network: b.Network, Owner: b.Owner, Agent: b.Agent, Generation: b.Generation, Digest: sha256.Sum256(raw)}
		deny(t, f.plan, pin, seal(t, f.key, raw), time.Unix(b.Issued, 0))
	}
	f.review.Generation = math.MaxInt64
	f.review.Previous = f.pin.Digest
	f.review.Expires = math.MaxInt64 / 1000
	f.review.Issued = f.review.Expires - int64(f.plan.Placement.DurationSeconds)
	f.approve(t)
	f.verified(t)
}

func TestValidityWindowAndCanceledContexts(t *testing.T) {
	f := makeFixture(t, 32)
	v := f.verified(t)
	start, end := time.Unix(issued, 0), time.Unix(f.review.Expires, 0)
	for _, now := range []time.Time{start, end.Add(-time.Nanosecond)} {
		must(t, v.Valid(f.pin, now))
		_, err := Verify(t.Context(), f.plan, f.pin, f.envelope, now)
		must(t, err)
	}
	for _, now := range []time.Time{start.Add(-time.Nanosecond), end, end.Add(time.Second)} {
		invalid(t, v.Valid(f.pin, now))
		deny(t, f.plan, f.pin, f.envelope, now)
	}
	var zero Verified
	invalid(t, zero.Valid(Pin{}, start))
	invalid(t, zero.CheckChunk(0, nil))
	invalid(t, zero.CheckContent(nil))
	stopped, stop := context.WithCancel(t.Context())
	stop()
	late, cancel := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer cancel()
	for _, ctx := range []context.Context{stopped, late} {
		if raw, err := ForReview(ctx, f.plan, f.review, f.data); !errors.Is(err, ctx.Err()) || raw != nil {
			t.Fatalf("canceled review: %v", err)
		}
		if got, err := Verify(ctx, f.plan, f.pin, f.envelope, start); !errors.Is(err, ctx.Err()) || !reflect.DeepEqual(got, Verified{}) {
			t.Fatalf("canceled approval: %v", err)
		}
	}
}

func TestChunkBoundariesAndWholeContent(t *testing.T) {
	const chunk = 16384
	if MaxComponent != 2<<20 || artifacts.ChunkSize != chunk || artifacts.PieceSize(MaxComponent) != chunk {
		t.Fatal("public object limits changed")
	}
	for _, size := range []int{8, chunk - 1, chunk, chunk + 1, 2*chunk + 7, 2 << 20} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			f := makeFixture(t, size)
			v := f.verified(t)
			must(t, v.CheckContent(f.data))
			pins := v.Chunks()
			want := (size + chunk - 1) / chunk
			if len(pins) != want {
				t.Fatalf("chunk count %d want %d", len(pins), want)
			}
			for i, pin := range pins {
				part := f.data[i*chunk : min(size, (i+1)*chunk)]
				length, err := v.ChunkSize(uint32(i))
				must(t, err)
				if int(length) != len(part) || pin != sha256.Sum256(part) {
					t.Fatalf("invalid chunk commitment %d", i)
				}
				must(t, v.CheckChunk(uint32(i), part))
				invalid(t, v.CheckChunk(uint32(i), part[:len(part)-1]))
				invalid(t, v.CheckChunk(uint32(i), append(bytes.Clone(part), 0)))
				altered := bytes.Clone(part)
				altered[0] ^= 1
				invalid(t, v.CheckChunk(uint32(i), altered))
			}
			for _, i := range []uint32{uint32(want), math.MaxUint32} {
				length, err := v.ChunkSize(i)
				invalid(t, err)
				if length != 0 {
					t.Fatal("out-of-bounds size")
				}
				invalid(t, v.CheckChunk(i, f.data[:1]))
			}
			invalid(t, v.CheckContent(f.data[:size-1]))
			invalid(t, v.CheckContent(append(bytes.Clone(f.data), 0)))
			f.data[size-1] ^= 1
			invalid(t, v.CheckContent(f.data))
		})
	}
}

func TestInconsistentSignedContentCommitments(t *testing.T) {
	f := makeFixture(t, 2*artifacts.ChunkSize)
	for _, alter := range []func(*body, []byte){
		func(b *body, _ []byte) { slices.Reverse(b.Chunks) },
		func(b *body, _ []byte) { b.Component[0] ^= 1 },
		func(b *body, d []byte) {
			d[4] = 1
			b.Component = sha256.Sum256(d)
			b.Chunks[0] = sha256.Sum256(d[:artifacts.ChunkSize])
		},
	} {
		b := f.record
		b.Chunks = slices.Clone(b.Chunks)
		data := bytes.Clone(f.data)
		alter(&b, data)
		raw := canonical(t, b)
		wire := seal(t, f.key, raw)
		deny(t, f.plan, f.pin, wire, time.Unix(issued, 0))
		pin := f.pin
		pin.Digest = sha256.Sum256(raw)
		v, err := Verify(t.Context(), f.plan, pin, wire, time.Unix(issued, 0))
		must(t, err)
		invalid(t, v.CheckContent(data))
	}
}

// Sign opaque bytes using the test key. Seal itself rejects malformed CBOR,
// so the negative cases must reach Verify with genuine signatures.
func signWire(t *testing.T, key ed25519.PrivateKey, protected []byte, unprotected map[int]int, payload []byte) []byte {
	t.Helper()
	input := canonical(t, []any{"Signature1", protected, []byte{}, payload})
	return canonical(t, []any{protected, unprotected, payload, ed25519.Sign(key, input)})
}

func TestMalformedSignedPayloadAndEnvelope(t *testing.T) {
	f := makeFixture(t, 513)
	now := time.Unix(issued, 0)
	protected := []byte{0xa1, 1, 0x32}
	empty := map[int]int{}
	if !bytes.Equal(signWire(t, f.key, protected, empty, f.raw), f.envelope) || !bytes.HasPrefix(f.raw, []byte{0xb4, 1}) {
		t.Fatal("COSE or release wire encoding changed")
	}
	unsigned := bytes.Clone(f.envelope)
	unsigned[len(unsigned)-1] ^= 1
	for _, bad := range [][]byte{
		nil, f.raw, unsigned, f.envelope[:len(f.envelope)-1], append(bytes.Clone(f.envelope), 0),
		append([]byte{0xd2}, f.envelope...), append([]byte{0x98, 4}, f.envelope[1:]...),
		signWire(t, f.key, []byte{0xa1, 1, 0x27}, empty, f.raw),
		signWire(t, f.key, protected, map[int]int{4: 1}, f.raw),
		signWire(t, f.key, []byte{0xa1, 0x18, 1, 0x32}, empty, f.raw),
		make([]byte, MaxEnvelope), make([]byte, MaxEnvelope+1),
	} {
		deny(t, f.plan, f.pin, bad, now)
	}
	// Field seven is a required zero-valued predecessor for generation one.
	// Removing it would pass a decoder that silently supplies zero values.
	fields, err := records.OpenTyped[map[uint64]any](f.envelope, f.pin.Owner[:])
	must(t, err)
	delete(fields, 7)
	missing := canonical(t, fields)
	fields[7] = [32]byte{}
	fields[21] = true
	unknown := canonical(t, fields)
	delete(fields, 21)
	fields[11] = uint64(math.MaxUint32) + 1
	overflow := canonical(t, fields)
	for _, raw := range [][]byte{
		missing, unknown, overflow, []byte{0xa0}, []byte{0xf6},
		append([]byte{0xb4, 0x18, 1}, f.raw[2:]...),
		append([]byte{0xb5, 1, 1}, f.raw[1:]...),
		append(append([]byte{0xbf}, f.raw[1:]...), 0xff),
		append(bytes.Clone(f.raw), 0), append([]byte{0xc1}, f.raw...),
	} {
		wire := signWire(t, f.key, protected, empty, raw)
		pin := f.pin
		pin.Digest = sha256.Sum256(raw)
		deny(t, f.plan, pin, wire, now)
		deny(t, f.plan, f.pin, wire, now)
	}
}
