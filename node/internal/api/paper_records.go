package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func (c *control) paperAccess(ctx context.Context, q rpc.ControlRequest) error {
	if ctx.Value(roleKey{}) != "cli" || rpc.CheckRequest(q) != nil || q.GetHeader().Profile != c.auth.profile {
		return denied
	}
	if _, maintenance := q.(*v1.ApplyPaperBuildRequest); maintenance != (c.cfg.ApplyPaperBuild != nil) {
		return denied
	}
	return ctx.Err()
}

func paperManifest(raw []byte, form bool) (manifest.Plan, error) {
	if form {
		return manifest.ParseForm(raw)
	}
	return manifest.ParseYAML(raw)
}

// Unlike Plan these checks never register a preview for later deployment.
func (c *control) ValidateManifest(ctx context.Context, q *v1.ValidateManifestRequest) (*v1.PlanResponse, error) {
	if err := c.paperAccess(ctx, q); err != nil {
		return nil, err
	}
	p, err := paperManifest(q.Manifest, q.Form)
	if err != nil {
		return nil, invalid
	}
	raw, err := p.Canonical()
	if err != nil {
		return nil, invalid
	}
	normalized, err := json.Marshal(p)
	if err != nil {
		return nil, invalid
	}
	digest := sha256.Sum256(raw)
	return &v1.PlanResponse{PlanSha256: digest[:], NormalizedJson: normalized}, nil
}

func (c *control) VerifyPlan(ctx context.Context, q *v1.VerifyPlanRequest) (*v1.VerifiedPlan, error) {
	if err := c.paperAccess(ctx, q); err != nil {
		return nil, err
	}
	p, err := paperManifest(q.Manifest, q.Form)
	if err != nil {
		return nil, invalid
	}
	owner, err := identity.PinOwner(q.Network, hex.EncodeToString(q.Owner))
	if err != nil {
		return nil, invalid
	}
	digest, err := owner.VerifyPlan(ctx, p, q.Approval, time.Now())
	if err != nil {
		return nil, invalid
	}
	return &v1.VerifiedPlan{PlanSha256: digest[:], Network: q.Network}, nil
}

func openPaperRelease(ctx context.Context, q *v1.PaperReleasePin) (release.Verified, error) {
	p, err := manifest.ParseYAML(q.Manifest)
	if err != nil {
		return release.Verified{}, invalid
	}
	pin := release.Pin{Network: q.Network, Owner: [32]byte(q.Owner), Agent: [32]byte(q.Agent), Digest: [32]byte(q.Release), Generation: q.Generation}
	return release.Verify(ctx, p, pin, q.Approval, time.Now())
}

// Each partial file belongs to this caller and exact signed release. A
// continuation cannot alter the manifest, signed approval or pins. Successful
// completion consumes the handle before checking the entire component.
type paperUpload struct {
	caller string
	pin    *v1.PaperReleasePin
	data   []byte
	timer  *time.Timer
}

func (s *paperSessions) appendComponent(ctx context.Context, q *v1.VerifyReleaseRequest) (component, handle []byte, err error) {
	if uint32(len(q.Chunk)) == q.Size {
		return q.Chunk, nil, nil
	}
	caller, _ := ctx.Value(callerKey{}).(string)
	s.mu.Lock()
	defer s.mu.Unlock()
	if caller == "" || s.closed || ctx.Err() != nil {
		return nil, nil, denied
	}
	var id [32]byte
	if q.Offset == 0 {
		if len(s.uploads) >= 4 {
			return nil, nil, full
		}
		if s.uploads == nil {
			s.uploads = make(map[[32]byte]*paperUpload)
		}
		if _, err := rand.Read(id[:]); err != nil || s.uploads[id] != nil {
			return nil, nil, unavailable
		}
		entry := &paperUpload{caller: caller, pin: proto.Clone(q.Pin).(*v1.PaperReleasePin), data: make([]byte, 0, q.Size)}
		s.uploads[id] = entry
		entry.timer = time.AfterFunc(30*time.Second, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.uploads[id] == entry {
				delete(s.uploads, id)
			}
		})
	} else {
		id = [32]byte(q.Upload)
	}
	entry := s.uploads[id]
	if entry == nil || caller != entry.caller || len(entry.data) != int(q.Offset) || cap(entry.data) != int(q.Size) || !proto.Equal(entry.pin, q.Pin) {
		return nil, nil, denied
	}
	entry.data = append(entry.data, q.Chunk...)
	if len(entry.data) < int(q.Size) {
		return nil, id[:], nil
	}
	delete(s.uploads, id)
	entry.timer.Stop()
	return entry.data, nil, nil
}

func (c *control) VerifyRelease(ctx context.Context, q *v1.VerifyReleaseRequest) (*v1.VerifiedRelease, error) {
	if err := c.paperAccess(ctx, q); err != nil {
		return nil, err
	}
	v, err := openPaperRelease(ctx, q.Pin)
	if err != nil || v.Size() != q.Size {
		return nil, invalid
	}
	content, id, err := c.paperSessions.appendComponent(ctx, q)
	if err != nil {
		return nil, err
	}
	r := &v1.VerifiedRelease{Release: q.Pin.Release, Received: q.Offset + uint32(len(q.Chunk)), Upload: id}
	if len(id) > 0 {
		return r, nil
	}
	if v.CheckContent(content) != nil || v.Expires() <= time.Now().Unix() || ctx.Err() != nil {
		return nil, invalid
	}
	p, component, evidence := v.PlanDigest(), v.Component(), v.Evidence()
	r.Plan, r.Component, r.Evidence, r.Expires = p[:], component[:], evidence[:], v.Expires()
	return r, nil
}

func (c *control) VerifyActivation(ctx context.Context, q *v1.VerifyActivationRequest) (*v1.VerifiedActivation, error) {
	if err := c.paperAccess(ctx, q); err != nil {
		return nil, err
	}
	v, err := openPaperRelease(ctx, q.Pin)
	if err != nil {
		return nil, invalid
	}
	var grant routing.Grant
	if q.SkewMs == 0 {
		grant, err = routing.Recover(ctx, v, [32]byte(q.Activation), q.Approval, time.Now())
	} else {
		grant, err = routing.RecoverWithSkew(ctx, v, [32]byte(q.Activation), q.Approval, time.Now(), time.Duration(q.SkewMs)*time.Millisecond)
	}
	if err != nil {
		return nil, invalid
	}
	members := grant.Members()
	now := time.Now()
	if !grant.ValidAt(now) || q.SkewMs == 0 && (len(members) != 3 || grant.Check(members[0], now) != nil) || q.SkewMs > 0 && len(members) != 4 {
		return nil, invalid
	}
	r := &v1.VerifiedActivation{Release: q.Pin.Release, Activation: q.Activation, Members: uint32(len(members)), ExpiresMs: grant.ExpiresMS()}
	if q.SkewMs > 0 {
		r.HandoverMs = members[3].Slot.StartsMS
		for _, member := range members {
			key := member.Slot.Provider[:]
			if grant.Check(member, now) == nil {
				r.Eligible = append(r.Eligible, key)
			}
			if grant.CheckPrefetch(member, members[3], now) == nil {
				r.Sources = append(r.Sources, key)
			}
		}
	}
	return r, ctx.Err()
}

// Pair each checked response with the request that was actually signed.
func checkPaperReply(req rpc.ControlRequest, reply any) error {
	if _, ok := req.(*v1.ValidateManifestRequest); ok {
		r, ok := reply.(*v1.PlanResponse)
		if !ok || len(r.GetPlanSha256()) != 32 || len(r.NormalizedJson) == 0 || len(r.NormalizedJson) > manifest.MaxBytes || !json.Valid(r.NormalizedJson) {
			return denied
		}
		return nil
	}
	m, ok := reply.(proto.Message)
	if !ok || rpc.CheckPaperReply(m) != nil {
		return denied
	}
	switch q := req.(type) {
	case *v1.VerifyPlanRequest:
		if r, ok := reply.(*v1.VerifiedPlan); ok && r.Network == q.Network {
			return nil
		}
	case *v1.VerifyReleaseRequest:
		if r, ok := reply.(*v1.VerifiedRelease); ok && bytes.Equal(r.Release, q.Pin.Release) && r.Received == q.Offset+uint32(len(q.Chunk)) &&
			(r.Received == q.Size && len(r.Upload) == 0 && r.Expires > time.Now().Unix() || r.Received < q.Size && len(r.Upload) > 0 && (q.Offset == 0 || bytes.Equal(r.Upload, q.Upload))) {
			return nil
		}
	case *v1.VerifyActivationRequest:
		if r, ok := reply.(*v1.VerifiedActivation); ok && bytes.Equal(r.Release, q.Pin.Release) && bytes.Equal(r.Activation, q.Activation) &&
			(q.SkewMs > 0) == (r.Members == 4) && r.ExpiresMs > time.Now().UnixMilli() {
			return nil
		}
	case *v1.ReviewPaperBuildRequest:
		if r, ok := reply.(*v1.PaperBuildReview); ok && r.End > time.Now().Unix() && (q.Lifetime > 0 && r.End-r.Start == int64(q.Lifetime) ||
			q.Lifetime == 0 && bytes.Equal(r.Request, q.Request) && bytes.Equal(r.Agent, q.Agent) && bytes.Equal(r.Author, q.Author)) {
			return nil
		}
	case *v1.ProposePaperBuildRequest:
		if r, ok := reply.(*v1.PaperProposal); ok && bytes.Equal(r.Review, q.Review) && q.Cancel == (len(r.Proposal) == 0) {
			return nil
		}
	case *v1.VerifyPaperBuildRequest:
		if r, ok := reply.(*v1.VerifiedPaperBuild); ok && sha256.Sum256(q.Packet.Proposal) == [32]byte(r.ProposalSha256) &&
			bytes.Equal(r.Review, q.Packet.Review) && bytes.Equal(r.Head, q.Packet.Head) {
			return nil
		}
	case *v1.MeasureBuilderRequest:
		if _, ok := reply.(*v1.BuilderMeasurement); ok {
			return nil
		}
	case *v1.ApplyPaperBuildRequest:
		if r, ok := reply.(*v1.PaperBuildResult); ok && bytes.Equal(r.Head, q.Packet.Head) && r.Generation == q.Packet.Source.Generation && (q.Action == "checkpoint") == (r.Directory == "") {
			return nil
		}
	}
	return denied
}
