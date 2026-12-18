package build

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/identity/workload"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
)

// Existing unpaired fixtures exercise the general ledger's next-free slot.
func (s Snapshot) admit(ctx context.Context, db *storage.Store, e *policy.Evaluator, author Author, proposal Proposal) (storage.BuildReceipt, *Ticket, error) {
	return s.admitAt(ctx, db, e, author, proposal, 0)
}

func cache(t *testing.T) string {
	dir := os.Getenv("BUNKER_TEST_CRATE_CACHE")
	if dir == "" {
		t.Skip("requires local pinned archives, see make build-admission-check")
	}
	return dir
}

func testKey(t *testing.T) (policy.Key, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(key) })
	return policy.Key(pub), key
}

func project(t *testing.T) (manifest.Plan, Environment, []Source) {
	t.Helper()
	load := func(path string) []byte {
		data, err := os.ReadFile(filepath.Join("../../..", path))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	plan, err := manifest.ParseYAML(load("paper-index.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var src []Source
	for _, in := range inputs {
		path := in.path
		if path == "Cargo.toml" || path == "Cargo.lock" {
			path = "tests/fixtures/build/paper-index/" + path
		}
		src = append(src, Source{Path: in.path, Class: policy.Public, Data: load(path)})
	}
	// A synthetic author edits the implementation. No host compilation.
	src[6].Data = append(src[6].Data, []byte("\n// public author revision 2\n")...)
	key, _ := testKey(t)
	env := Environment{Builder: key, Image: policy.Digest{1}, Toolchain: policy.Digest{2}, Packer: policy.Digest{3}, Harness: policy.Digest{4}}
	return plan, env, src
}

type credentials struct {
	agent      *workload.Agent
	author     Author
	evaluator  *policy.Evaluator
	grant      policy.SignedGrant
	clock      *testkit.Clock
	renew      func() policy.SignedGrant
	signedHead []byte
	rotate     func(*storage.Store, *policy.Evaluator)
}

func authorize(t *testing.T, p Preview) credentials {
	t.Helper()
	owner, key := testKey(t)
	audience, _ := testKey(t)
	const now = 1800000000
	clock := testkit.NewClock(time.Unix(now, 0))
	id := workload.AgentID{9}
	agent, err := workload.NewAgent(p.Network, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = agent.Close() })
	author := Author{id, policy.Key(agent.Public())}
	sign := func(payload []byte, err error) []byte {
		if err != nil {
			t.Fatal(err)
		}
		sig, err := records.Seal(key, payload)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	head := policy.Head{Network: p.Network, Audience: audience, Generation: 1, NotBefore: now - 5, Expires: now + 120, Bindings: []policy.Binding{p.Binding}}
	raw, err := head.Payload()
	signature := sign(raw, err)
	a := policy.Anchor{Network: p.Network, Owner: owner, Audience: audience, Generation: 1, Head: sha256.Sum256(raw)}
	e, err := policy.Load(a, signature, clock)
	if err != nil {
		t.Fatal(err)
	}
	grant := policy.Grant{Network: p.Network, Audience: audience, Generation: 1, Head: a.Head, Issuer: owner, Subject: author.Key, ID: policy.Digest{7}, NotBefore: now, Expires: now + 60, Permission: p.Binding}
	signed := policy.SignedGrant{Grant: grant, Signature: sign(grant.Payload())}
	renew := func() policy.SignedGrant {
		grant.ID[0]++
		grant.Expires = now + 90
		return policy.SignedGrant{Grant: grant, Signature: sign(grant.Payload())}
	}
	return credentials{agent, author, e, signed, clock, renew, signature, func(db *storage.Store, active *policy.Evaluator) {
		head.Previous = a.Head
		head.Generation++
		if err := db.AdvanceBuildAuthority(t.Context(), active, head, sign(head.Payload())); err != nil {
			t.Fatal(err)
		}
	}}
}

func (c *credentials) enroll(t *testing.T, db *storage.Store) {
	t.Helper()
	current, err := db.InitializeBuildAuthority(t.Context(), c.evaluator.Anchor(), c.signedHead, c.clock)
	if err != nil {
		t.Fatal(err)
	}
	c.evaluator = current
}

func (c credentials) propose(t *testing.T, p Preview, op byte) Proposal {
	t.Helper()
	id := policy.Digest{op}
	sig, err := c.agent.ProposeBuild(p.Intent(c.evaluator.Anchor(), id, c.grant))
	if err != nil {
		t.Fatal(err)
	}
	return Proposal{id, sig, c.grant}
}

func ledger(t *testing.T, dir string, key policy.Key) *storage.Store {
	t.Helper()
	db, err := storage.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.BindPeer(t.Context(), key[:]); err != nil {
		t.Fatal(err)
	}
	return db
}

func profileDir(t *testing.T) string {
	t.Helper()
	p, err := profile.Open(filepath.Join(t.TempDir(), "node"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p.Dir()
}

func TestPublicBuildAdmission(t *testing.T) {
	dir := cache(t)
	plan, env, src := project(t)
	ctx := t.Context()
	frozen, err := Freeze(ctx, plan, env, src, dir)
	if err != nil {
		t.Fatal(err)
	}
	p := frozen.Preview()
	if len(frozen.archives) != 34 || p.Limit != 2 || p.Binding.Maximum.InputBytes != 19823+uint32(len("\n// public author revision 2\n")) {
		t.Fatal("wrong recipe")
	}
	original := bytes.Clone(src[6].Data)
	src[6].Data[0] ^= 1
	plan.Build.RequiredChecks[0] = "changed"
	c := authorize(t, p)
	audience := c.evaluator.Anchor().Audience
	path := profileDir(t)
	db := ledger(t, path, audience)
	c.enroll(t, db)
	first := c.propose(t, p, 1)
	r, ticket, err := frozen.admit(ctx, db, c.evaluator, c.author, first)
	if err != nil || ticket == nil || r.Ordinal != 1 || r.Replay {
		t.Fatal("admission", r, err)
	}
	var group sync.WaitGroup
	success := make(chan bool, 16)
	for range cap(success) {
		copyOfTicket := *ticket
		group.Go(func() {
			s, err := copyOfTicket.take(ctx, c.evaluator, env)
			if err == nil {
				if !bytes.Contains(s.payload, original) || s.preview != p ||
					s.attempt.Intent != p.Intent(c.evaluator.Anchor(), first.ID, first.Grant) ||
					s.attempt.ProposalHash != sha256.Sum256(first.Signature) || s.attempt.Ordinal != 1 ||
					bytes.Contains(s.payload, first.Grant.Signature) || bytes.Contains(s.payload, first.Signature) {
					t.Error("input changed")
				}
				success <- true
			} else if !errors.Is(err, ErrConsumed) {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if len(success) != 1 {
		t.Fatal("ticket accepted", len(success), "times")
	}

	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = ledger(t, path, audience)
	c.evaluator, err = db.LoadBuildAuthority(ctx, c.evaluator.Anchor(), c.clock)
	if err != nil {
		t.Fatal(err)
	}
	r, ticket, err = frozen.admit(ctx, db, c.evaluator, c.author, first)
	if err != nil || ticket != nil || r.Ordinal != 1 || !r.Replay {
		t.Fatal("restart replay", r, err)
	}
	r, ticket, err = frozen.admit(ctx, db, c.evaluator, c.author, c.propose(t, p, 2))
	if err != nil || ticket == nil || r.Ordinal != 2 || r.Replay {
		t.Fatal("second admission", r, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := ticket.take(canceled, c.evaluator, env); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := ticket.take(ctx, c.evaluator, env); !errors.Is(err, ErrConsumed) {
		t.Fatal("reused canceled ticket", err)
	}
	_, ticket, err = frozen.admit(ctx, db, c.evaluator, c.author, c.propose(t, p, 3))
	if !errors.Is(err, storage.ErrBuildQuota) || ticket != nil {
		t.Fatal("third admission", err)
	}
}

func TestBuildRefusesUntrustedInput(t *testing.T) {
	for _, tc := range []string{"private", "ciphertext", "invalid", "oversized", "duplicate", "traversal", "nul", "lock", "test", "secret", "missing", "no-build", "toolchain"} {
		t.Run(tc, func(t *testing.T) {
			p, env, src := project(t)
			want := ErrInput
			switch tc {
			case "private":
				src[6].Class = policy.OwnerPrivate
			case "ciphertext":
				src[6].Class = policy.Ciphertext
			case "invalid":
				src[6].Data = []byte{255}
			case "oversized":
				src[6].Data = bytes.Repeat([]byte("X"), maxSource+1)
			case "duplicate":
				src[6] = src[7]
			case "traversal":
				src[6].Path = "../outside"
			case "nul":
				src[6].Data = []byte{0}
			case "lock":
				src[0].Data[0] ^= 1
			case "test":
				src[9].Data[0] ^= 1
			case "secret":
				src[6].Data = []byte("PRIVATE KEY-----")
			case "missing":
				src = src[1:]
			case "no-build":
				p.Author.RequestableEffects = []string{"propose-release"}
			case "toolchain":
				env.Toolchain = policy.Digest{}
				want = ErrEnvironment
			}
			if s, err := Freeze(t.Context(), p, env, src, ""); !errors.Is(err, want) || s != nil {
				t.Fatal("not denied before cache access", err)
			}
		})
	}
}

func TestRefuseUnvalidatedLimits(t *testing.T) {
	for _, change := range []func(*manifest.Limits){
		func(l *manifest.Limits) { l.ReplyBytes = 1 },
		func(l *manifest.Limits) { l.InputBytes = 1 },
		func(l *manifest.Limits) { l.FuelPerEvent-- },
		func(l *manifest.Limits) { l.WasmMemoryBytes *= 2 },
		func(l *manifest.Limits) { l.WallMS-- },
		func(l *manifest.Limits) { l.ParallelEvents++ },
	} {
		p, env, src := project(t)
		change(&p.Service.Limits)
		if err := p.Validate(); err != nil {
			t.Fatal("expected a valid draft", err)
		}
		if s, err := Freeze(t.Context(), p, env, src, ""); !errors.Is(err, ErrInput) || s != nil {
			t.Fatal("admitted an untested runtime profile", err)
		}
	}
}

func TestFrozenBinding(t *testing.T) {
	dir := cache(t)
	p, env, src := project(t)
	freeze := func() Preview {
		s, err := Freeze(t.Context(), p, env, src, dir)
		if err != nil {
			t.Fatal(err)
		}
		return s.Preview()
	}
	b := freeze()
	slices.Reverse(src)
	if freeze() != b {
		t.Fatal("wire order changed digest")
	}
	slices.Reverse(src)

	env.Builder, _ = testKey(t)
	if v := freeze(); v.Revision != b.Revision || v.Binding.Scope.Destination == b.Binding.Scope.Destination {
		t.Fatal("builder scope")
	}
	env.Toolchain[0] ^= 42
	if v := freeze(); v.Revision != b.Revision || v.Binding.Scope.Resource == b.Binding.Scope.Resource {
		t.Fatal("toolchain scope")
	}
	env.Toolchain = b.Environment.Toolchain
	p.Author.MaxBuildsPerRevision = 1
	if v := freeze(); v.Revision != b.Revision || v.Binding.Scope.Resource == b.Binding.Scope.Resource {
		t.Fatal("build cap scope")
	}
	src[6].Data = append(src[6].Data, ' ')
	if v := freeze(); v.Revision == b.Revision {
		t.Fatal("changed code not detected")
	}
}

func TestBuildAuthorization(t *testing.T) {
	dir := cache(t)
	p, env, src := project(t)
	ctx := t.Context()
	s, err := Freeze(ctx, p, env, src, dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []string{"agent", "signature", "scope", "grant", "ledger", "operation", "rotation", "time", "closed", "changed builder", "replacement"} {
		t.Run(tc, func(t *testing.T) {
			c := authorize(t, s.Preview())
			op := c.propose(t, s.Preview(), 1)
			pin := c.evaluator.Anchor().Audience
			after := false
			switch tc {
			case "agent":
				c.author.ID[0] ^= 2
			case "signature":
				op.Signature[0] ^= 1
			case "scope":
				op.Grant.Grant.Permission.MaxDepth = 1
			case "grant":
				op.Grant.Signature = bytes.Clone(op.Grant.Signature)
				op.Grant.Signature[0] ^= 1
			case "ledger":
				pin, _ = testKey(t)
			case "operation":
				op.ID[0] ^= 2
			default:
				after = true
			}
			db := ledger(t, profileDir(t), pin)
			if tc != "ledger" {
				c.enroll(t, db)
			}
			_, ticket, err := s.admit(ctx, db, c.evaluator, c.author, op)
			if !after {
				if ticket != nil || !errors.Is(err, policy.ErrDenied) {
					t.Fatal("accepted changed authority", err)
				}
				return
			}

			if err != nil || ticket == nil {
				t.Fatal("admission", err)
			}
			actual, current := env, c.evaluator
			switch tc {
			case "rotation":
				c.rotate(db, c.evaluator)
			case "time":
				c.clock.Advance(60 * time.Second)
			case "closed":
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			case "changed builder":
				actual.Builder, _ = testKey(t)
			case "replacement":
				current = authorize(t, s.Preview()).evaluator
			}
			if got, err := ticket.take(ctx, current, actual); err == nil || got.payload != nil || got.attempt != (attempt{}) {
				t.Fatal("stale launch")
			}
		})
	}
}

func TestReplacementGrantRequiresFreshProposal(t *testing.T) {
	dir := cache(t)
	p, env, src := project(t)
	ctx := t.Context()
	s, err := Freeze(ctx, p, env, src, dir)
	if err != nil {
		t.Fatal(err)
	}
	c := authorize(t, s.Preview())
	db := ledger(t, profileDir(t), c.evaluator.Anchor().Audience)
	c.enroll(t, db)
	op := c.propose(t, s.Preview(), 1)
	c.clock.Advance(60 * time.Second)
	c.grant = c.renew()
	op.Grant = c.grant
	if _, ticket, err := s.admit(ctx, db, c.evaluator, c.author, op); ticket != nil || !errors.Is(err, policy.ErrDenied) {
		t.Fatal("extended author consent with replacement owner grant", err)
	}
	op = c.propose(t, s.Preview(), 1)
	r, ticket, err := s.admit(ctx, db, c.evaluator, c.author, op)
	if err != nil || ticket == nil || r.Ordinal != 1 {
		t.Fatal("fresh proposal", err)
	}
	clear(op.Grant.Signature)
	if _, err := ticket.take(ctx, c.evaluator, env); err != nil {
		t.Fatal("mutated signed input after admission", err)
	}
}

// A second evaluator can still carry a valid, unexpired signature on the
// previous authority. The persisted successor must invalidate it even when
// the admitting process missed the rotation.
func TestRevokeThenRestart(t *testing.T) {
	ctx := t.Context()
	p, env, src := project(t)
	s, err := Freeze(ctx, p, env, src, cache(t))
	if err != nil {
		t.Fatal(err)
	}
	c := authorize(t, s.Preview())
	old := c.evaluator
	pin := old.Anchor()
	path := profileDir(t)
	db := ledger(t, path, pin.Audience)
	op := c.propose(t, s.Preview(), 1)
	if _, tk, err := s.admit(ctx, db, old, c.author, op); tk != nil || !errors.Is(err, policy.ErrStale) {
		t.Fatal("uninitialized authority accepted", err)
	}
	c.enroll(t, db)
	_, tk, err := s.admit(ctx, db, old, c.author, op)
	if err != nil || tk == nil {
		t.Fatal("live admission", err)
	}
	c.rotate(db, c.evaluator)
	if _, err := tk.take(ctx, old, env); !errors.Is(err, policy.ErrStale) {
		t.Fatal("revoked ticket", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = ledger(t, path, pin.Audience)
	if _, err := db.LoadBuildAuthority(ctx, pin, c.clock); !errors.Is(err, policy.ErrStale) {
		t.Fatal("loaded expired checkpoint", err)
	}
	if _, err := db.LoadBuildAuthority(ctx, c.evaluator.Anchor(), c.clock); err != nil {
		t.Fatal(err)
	}
	c.evaluator = old
	op2 := c.propose(t, s.Preview(), 2)
	if _, tk, err := s.admit(ctx, db, old, c.author, op2); tk != nil || !errors.Is(err, policy.ErrStale) {
		t.Fatal("new admission under a revoked grant", err)
	}
}

// Admission-only tests have no VM. Only test code may exercise the
// payload encoder without measuring boot media.
func (t Ticket) take(ctx context.Context, current *policy.Evaluator, env Environment) (launchInput, error) {
	s, err := t.consume(ctx, current, env)
	if err != nil {
		return launchInput{}, err
	}
	return s.handoff(ctx, current)
}
