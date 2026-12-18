package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"sync"
	"time"

	"bunker.local/node/internal/build"
	"bunker.local/node/internal/identity/workload"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type paperClock struct{}

func (paperClock) Now() time.Time { return time.Now() }

// Session keys never enter a reply or the on-disk profile. A failed approval
// consumes its session, just as a successful pair of signatures does.
type pendingAuthor struct {
	caller string
	review *build.PaperReview
	agent  *workload.Agent
	timer  *time.Timer
}
type paperSessions struct {
	mu      sync.Mutex
	closed  bool
	authors map[[32]byte]*pendingAuthor
	uploads map[[32]byte]*paperUpload
}

func (s *paperSessions) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for _, a := range s.authors {
		a.timer.Stop()
		_ = a.agent.Close()
	}
	for _, u := range s.uploads {
		u.timer.Stop()
	}
	clear(s.authors)
	clear(s.uploads)
}

func (s *paperSessions) save(ctx context.Context, r *build.PaperReview, agent *workload.Agent) error {
	caller, _ := ctx.Value(callerKey{}).(string)
	s.mu.Lock()
	defer s.mu.Unlock()
	if caller == "" || s.closed || ctx.Err() != nil {
		return denied
	}
	id := r.Digest()
	if len(s.authors) >= 4 || s.authors[id] != nil {
		return full
	}
	if s.authors == nil {
		s.authors = make(map[[32]byte]*pendingAuthor)
	}
	_, end := r.Window()
	ttl := time.Until(time.Unix(end, 0))
	if ttl <= 0 {
		return denied
	}
	a := &pendingAuthor{caller: caller, review: r, agent: agent}
	s.authors[id] = a
	a.timer = time.AfterFunc(ttl, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.authors[id] == a {
			delete(s.authors, id)
			_ = a.agent.Close()
		}
	})
	return nil
}

func (s *paperSessions) take(ctx context.Context, id [32]byte) *pendingAuthor {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.authors[id]
	if a == nil || ctx.Value(callerKey{}) != a.caller {
		return nil
	}
	delete(s.authors, id)
	a.timer.Stop()
	return a
}

func freezePaper(ctx context.Context, x *v1.PaperSources) (*build.Snapshot, build.PaperPins, error) {
	pins := build.PaperPins{Owner: policy.Key(x.Owner), Audience: policy.Key(x.Audience), Generation: x.Generation}
	if len(x.Previous) > 0 {
		pins.Previous = policy.Digest(x.Previous)
	}
	env := build.Environment{Builder: policy.Key(x.Builder), Image: policy.Digest(x.Image), Toolchain: policy.Digest(x.Toolchain), Packer: policy.Digest(x.Packer), Harness: policy.Digest(x.Harness)}
	plan, err := manifest.ParseYAML(x.Manifest)
	if err != nil {
		return nil, pins, invalid
	}
	snap, err := build.FreezePaper(ctx, plan, env, x.TemplateRoot, x.Cache, x.Index, x.Lib)
	if err != nil {
		return nil, pins, status.Error(codes.FailedPrecondition, "paper source rejected")
	}
	return snap, pins, nil
}

// A plain standalone node may opt into public authoring without installing
// a worker, owner service, or compilation capability.
func (c *control) paperAuthoring(adds bool) error {
	if !c.cfg.PaperBuild {
		_, err := c.agents(adds)
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if adds && c.draining {
		return unavailable
	}
	return nil
}

func (c *control) ReviewPaperBuild(ctx context.Context, q *v1.ReviewPaperBuildRequest) (*v1.PaperBuildReview, error) {
	if err := c.paperAccess(ctx, q); err != nil {
		return nil, err
	}
	if err := c.paperAuthoring(true); err != nil {
		return nil, err
	}
	snapshot, pins, err := freezePaper(ctx, q.Source)
	if err != nil {
		return nil, err
	}
	p := snapshot.Preview()
	var r *build.PaperReview
	if q.Lifetime > 0 {
		if _, err := rand.Read(pins.Author.ID[:]); err != nil {
			return nil, unavailable
		}
		agent, err := workload.NewAgent(p.Network, pins.Author.ID)
		if err != nil {
			return nil, unavailable
		}
		pins.Author.Key = policy.Key(agent.Public())
		now := time.Now()
		r, err = snapshot.NewPaperReview(pins, now.Unix(), now.Unix()+int64(q.Lifetime), now)
		if err != nil {
			_ = agent.Close()
			return nil, invalid
		}
		if err := c.paperSessions.save(ctx, r, agent); err != nil {
			_ = agent.Close()
			return nil, err
		}
	} else {
		pins.Author = build.Author{ID: workload.AgentID(q.Agent), Key: policy.Key(q.Author)}
		r, err = snapshot.ReviewPaper(pins, q.Request, time.Now())
		if err != nil {
			return nil, invalid
		}
	}
	start, end := r.Window()
	digest, head, op, rebuild := r.Digest(), r.Head(), r.Operation(), r.RebuildOperation()
	return &v1.PaperBuildReview{
		Request: r.Request(), Review: digest[:], Head: head[:], Agent: pins.Author.ID[:], Author: pins.Author.Key[:], Network: p.Network, Start: start, End: end,
		Plan: p.Plan[:], Revision: p.Revision[:], Resource: p.Binding.Scope.Resource[:], Destination: p.Binding.Scope.Destination[:], InputSize: p.Binding.Maximum.InputBytes,
		Candidate: op[:], Rebuild: rebuild[:], Limit: p.Limit, Cpus: p.Budget.CPUs, Memory: p.Budget.MemoryBytes, Scratch: p.Budget.ScratchBytes, OutputSize: p.Budget.OutputBytes, Wall: p.Budget.WallSeconds,
	}, nil
}

func (c *control) ProposePaperBuild(ctx context.Context, q *v1.ProposePaperBuildRequest) (*v1.PaperProposal, error) {
	if err := c.paperAccess(ctx, q); err != nil {
		return nil, err
	}
	if err := c.paperAuthoring(!q.Cancel); err != nil {
		return nil, err
	}
	a := c.paperSessions.take(ctx, [32]byte(q.Review))
	if a == nil {
		return nil, denied
	}
	if q.Cancel {
		return &v1.PaperProposal{Review: q.Review}, a.agent.Close()
	}
	packet, err := a.review.Propose(ctx, a.agent, q.Approval, paperClock{})
	if a.agent.Close() != nil || err != nil || ctx.Err() != nil {
		return nil, denied
	}
	digest := sha256.Sum256(packet)
	return &v1.PaperProposal{Review: q.Review, Proposal: packet, Digest: digest[:]}, nil
}

func verifiedPaper(ctx context.Context, q *v1.PaperBuildPacket) (*build.VerifiedPaper, error) {
	snapshot, pins, err := freezePaper(ctx, q.Source)
	if err != nil {
		return nil, err
	}
	pins.Author = build.Author{ID: workload.AgentID(q.Agent), Key: policy.Key(q.Author)}
	verified, err := snapshot.VerifyPaper(ctx, pins, policy.Digest(q.Review), policy.Digest(q.Head), q.Proposal, paperClock{})
	if err != nil {
		return nil, invalid
	}
	return verified, nil
}

func (c *control) VerifyPaperBuild(ctx context.Context, q *v1.VerifyPaperBuildRequest) (*v1.VerifiedPaperBuild, error) {
	if err := c.paperAccess(ctx, q); err != nil {
		return nil, err
	}
	if err := c.paperAuthoring(true); err != nil {
		return nil, err
	}
	if _, err := verifiedPaper(ctx, q.Packet); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(q.Packet.Proposal)
	return &v1.VerifiedPaperBuild{ProposalSha256: digest[:], Review: q.Packet.Review, Head: q.Packet.Head}, nil
}

func (c *control) ApplyPaperBuild(ctx context.Context, q *v1.ApplyPaperBuildRequest) (*v1.PaperBuildResult, error) {
	if err := c.paperAccess(ctx, q); err != nil {
		return nil, err
	}
	out, err := c.cfg.ApplyPaperBuild(ctx, q)
	if err != nil {
		return nil, err
	}
	if checkPaperReply(q, out) != nil {
		return nil, denied
	}
	return out, nil
}

// VerifyStoppedPaper is also checked in the isolated maintenance daemon,
// before it opens the selected database or spends a build attempt.
func VerifyStoppedPaper(ctx context.Context, q *v1.ApplyPaperBuildRequest) (*build.VerifiedPaper, error) {
	if rpc.CheckRequest(q) != nil {
		return nil, invalid
	}
	return verifiedPaper(ctx, q.Packet)
}
