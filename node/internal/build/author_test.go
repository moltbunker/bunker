package build

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/identity/workload"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
)

func paperGrant(t *testing.T, r *PaperReview, key ed25519.PrivateKey) []byte {
	t.Helper()
	sign := func(payload []byte, err error) []byte {
		if err != nil {
			t.Fatal(err)
		}
		s, err := records.Seal(key, payload)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	approval, err := records.Canonical(paperApproval{Domain: "bunker/paper-build-approval", Version: 1,
		Review: r.Digest(), Head: sign(r.head.Payload()), Grant: sign(r.grant.Payload())})
	if err != nil {
		t.Fatal(err)
	}
	return approval
}

type sampleClock struct {
	current time.Time
	samples int
	at      int
	change  time.Duration
}

func (c *sampleClock) Now() time.Time {
	c.samples++
	if c.samples == c.at {
		c.current = c.current.Add(c.change)
	}
	return c.current
}

func TestPaperReviewAndPairs(t *testing.T) {
	ctx := t.Context()
	plan, env, sources := project(t)
	snap, err := Freeze(ctx, plan, env, sources, cache(t))
	if err != nil {
		t.Fatal(err)
	}
	owner, key := testKey(t)
	audience, _ := testKey(t)
	now := time.Unix(1800000000, 0)
	start, end := now.Unix()-10, now.Unix()+600
	clock := testkit.NewClock(now)
	newAuthor := func(id byte) (*workload.Agent, PaperPins) {
		agentID := workload.AgentID{id}
		a, err := workload.NewAgent("research", agentID)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = a.Close() })
		return a, PaperPins{Owner: owner, Audience: audience, Generation: 1, Author: Author{agentID, policy.Key(a.Public())}}
	}
	agent, pins := newAuthor(1)
	other, alternate := newAuthor(2)
	r, err := snap.NewPaperReview(pins, start, end, now)
	if err != nil {
		t.Fatal(err)
	}
	makePair := func(a *workload.Agent, p PaperPins) (*VerifiedPaper, []byte) {
		review, err := snap.NewPaperReview(p, start, end, now)
		if err != nil {
			t.Fatal(err)
		}
		packet, err := review.Propose(ctx, a, paperGrant(t, review, key), clock)
		if err != nil {
			t.Fatal(err)
		}
		v, err := snap.VerifyPaper(ctx, p, review.Digest(), review.Head(), packet, clock)
		if err != nil {
			t.Fatal(err)
		}
		return v, packet
	}
	v, raw := makePair(agent, pins)
	otherV, otherRaw := makePair(other, alternate)
	approval := paperGrant(t, r, key)
	t.Run("pins and interval", func(t *testing.T) {
		for _, mutate := range []func(*PaperPins){
			func(p *PaperPins) { p.Author.Key = env.Builder },
			func(p *PaperPins) { p.Owner = p.Audience },
			func(p *PaperPins) { p.Audience = policy.Key{} },
			func(p *PaperPins) { p.Generation = 0 },
			func(p *PaperPins) { p.Generation = 2 },
			func(p *PaperPins) { p.Previous = policy.Digest{1} },
			func(p *PaperPins) { p.Author.ID = workload.AgentID{} },
			func(p *PaperPins) { p.Generation = 1 << 63; p.Previous = policy.Digest{1} },
		} {
			p := pins
			mutate(&p)
			if _, err := snap.NewPaperReview(p, start, end, now); err == nil {
				t.Fatal("accepted invalid pins")
			}
		}
		for _, window := range [][2]int64{{0, end}, {start, now.Unix()}, {now.Unix() + 1, end}, {start, start + 3601}} {
			if _, err := snap.NewPaperReview(pins, window[0], window[1], now); !errors.Is(err, policy.ErrStale) {
				t.Fatal(err)
			}
		}
		next := pins
		next.Generation, next.Previous = 2, r.Head()
		successor, _ := makePair(agent, next)
		if successor.anchor.Head == r.Head() {
			t.Fatal("generation did not change the checkpoint")
		}
		bad := pins
		bad.Author.ID[1]++
		if _, err := snap.ReviewPaper(bad, r.Request(), now); err == nil {
			t.Fatal("substituted agent ID")
		}
	})
	t.Run("pair substitution", func(t *testing.T) {
		if _, err := r.Propose(ctx, other, approval, clock); err == nil {
			t.Fatal("different author")
		}
		if _, err := r.Propose(ctx, agent, bytes.Repeat([]byte{0}, MaxPaperApproval+1), clock); err == nil {
			t.Fatal("oversized approval")
		}
		second, err := records.DecodeUnsigned[paperPacket](otherRaw)
		if err != nil {
			t.Fatal(err)
		}
		for _, mutate := range []func(*paperPacket){
			func(p *paperPacket) { p.Signatures[1] = second.Signatures[1] },
			func(p *paperPacket) { p.Signatures[1] = p.Signatures[0] },
			func(p *paperPacket) { p.Approval = second.Approval },
			func(p *paperPacket) { p.Request = second.Request },
			func(p *paperPacket) { p.Domain = "bunker/paper-build-review" },
			func(p *paperPacket) { p.Version = 2 },
		} {
			pair, err := records.DecodeUnsigned[paperPacket](raw)
			if err != nil {
				t.Fatal(err)
			}
			mutate(&pair)
			packet, err := records.Canonical(pair)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := snap.VerifyPaper(ctx, pins, r.Digest(), r.Head(), packet, clock); err == nil {
				t.Fatal("accepted altered pair")
			}
		}
		for _, input := range [][]byte{nil, append(bytes.Clone(raw), 0), raw[:len(raw)-1], make([]byte, MaxPaperPacket+1)} {
			if _, err := snap.VerifyPaper(ctx, pins, r.Digest(), r.Head(), input, clock); err == nil {
				t.Fatal("accepted malformed packet")
			}
		}
	})
	t.Run("clock and cancellation", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		for _, check := range []func(context.Context, policy.Clock) error{
			func(c context.Context, k policy.Clock) error { _, err := r.Propose(c, agent, approval, k); return err },
			func(c context.Context, k policy.Clock) error {
				_, err := snap.VerifyPaper(c, pins, r.Digest(), r.Head(), raw, k)
				return err
			},
		} {
			if err := check(cancelled, clock); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			count := &sampleClock{current: now}
			if err := check(ctx, count); err != nil {
				t.Fatal(err)
			}
			for _, at := range []int{2, count.samples} {
				for _, change := range []time.Duration{-time.Second, 600 * time.Second} {
					if err := check(ctx, &sampleClock{current: now, at: at, change: change}); !errors.Is(err, policy.ErrStale) {
						t.Fatalf("clock drift at sample %d of %d accepted: %v", at, count.samples, err)
					}
				}
			}
		}
	})
	t.Run("lost candidate before rebuild", func(t *testing.T) {
		dir := profileDir(t)
		db := ledger(t, dir, audience)
		e, err := db.InitializeBuildAuthority(ctx, r.anchor, v.SignedHead(), clock)
		if err != nil {
			t.Fatal(err)
		}
		_, candidate, err := v.Admit(ctx, db, e)
		if err != nil || candidate == nil {
			t.Fatal(err)
		}
		// Abort without a clean shutdown between the two transactions.
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		reopened, err := storage.OpenExisting(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		if !reopened.Recovered() {
			t.Fatal("expected dirty profile recovery")
		}
		next, err := reopened.LoadBuildAuthority(ctx, r.anchor, clock)
		if err != nil {
			t.Fatal(err)
		}
		if receipt, ticket, err := v.Admit(ctx, reopened, next); err != nil || receipt.Ordinal != 1 || !receipt.Replay || ticket != nil {
			t.Fatal("reissued lost candidate", err)
		}
		if _, ticket, err := v.AdmitRebuild(ctx, reopened, next, candidate); err == nil || ticket != nil {
			t.Fatal("reused old controller ticket")
		}
		if _, ticket, err := otherV.Admit(ctx, reopened, next); !errors.Is(err, storage.ErrBuildConflict) || ticket != nil {
			t.Fatal("used the rebuild slot for a fresh pair", err)
		}
	})
	t.Run("distinct reservations", func(t *testing.T) {
		db := ledger(t, profileDir(t), audience)
		e, err := db.InitializeBuildAuthority(ctx, r.anchor, v.SignedHead(), clock)
		if err != nil {
			t.Fatal(err)
		}
		_, candidate, err := v.Admit(ctx, db, e)
		if err != nil || candidate == nil {
			t.Fatal(err)
		}
		if _, ticket, err := otherV.Admit(ctx, db, e); !errors.Is(err, storage.ErrBuildConflict) || ticket != nil {
			t.Fatal("second candidate consumed rebuild slot", err)
		}
		if _, ticket, err := otherV.AdmitRebuild(ctx, db, e, candidate); err == nil || ticket != nil {
			t.Fatal("spliced candidate")
		}
		receipt, ticket, err := v.AdmitRebuild(ctx, db, e, candidate)
		if err != nil || ticket == nil || receipt.Ordinal != 2 || receipt.Replay {
			t.Fatal(err)
		}
		if _, ticket, err := otherV.Admit(ctx, db, e); !errors.Is(err, storage.ErrBuildQuota) || ticket != nil {
			t.Fatal("third attempt", err)
		}
	})
}
