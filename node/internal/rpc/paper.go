package rpc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

// The release component can exceed a control frame. Only VerifyRelease accepts
// chunks, in order, of a fixed size except for the final one.
const PaperChunk = 256 << 10

func paperPins(pins ...[]byte) bool {
	for _, pin := range pins {
		if !validCommitment(pin) {
			return false
		}
	}
	return true
}

func paperInput(raw []byte, max int) bool { return len(raw) > 0 && len(raw) <= max }

func paperRelease(q *v1.PaperReleasePin) bool {
	return q != nil && records.ValidNetwork(q.Network) && paperPins(q.Owner, q.Agent, q.Release) &&
		q.Generation > 0 && q.Generation <= math.MaxInt64 && paperInput(q.Manifest, manifest.MaxBytes) && paperInput(q.Approval, release.MaxEnvelope)
}

func paperSources(q *v1.PaperSources) bool {
	return q != nil && q.Public && selectedPath(q.TemplateRoot) && selectedPath(q.Cache) &&
		paperInput(q.Manifest, manifest.MaxBytes) && len(q.Index) > 0 && len(q.Lib) > 0 && len(q.Index)+len(q.Lib) <= 256<<10 &&
		paperPins(q.Owner, q.Audience, q.Builder, q.Image, q.Toolchain, q.Packer, q.Harness) &&
		(q.Generation == 1 && len(q.Previous) == 0 || q.Generation > 1 && q.Generation <= math.MaxInt64 && validCommitment(q.Previous))
}

func paperPacket(q *v1.PaperBuildPacket) bool {
	return q != nil && paperSources(q.Source) && paperPins(q.Agent, q.Author, q.Review, q.Head) && paperInput(q.Proposal, 8192)
}

func paperMedia(q *v1.BuilderMedia) bool {
	return q != nil && selectedPath(q.Root) && paperPins(q.Kernel, q.Base, q.Host, q.Inventory)
}

func CheckPaperRequest(req ControlRequest) error {
	if req == nil || !validControlProof(req.GetHeader()) {
		return ErrControl
	}
	switch q := req.(type) {
	case *v1.ValidateManifestRequest:
		if paperInput(q.Manifest, manifest.MaxBytes) {
			return nil
		}
	case *v1.VerifyPlanRequest:
		if paperInput(q.Manifest, manifest.MaxBytes) && records.ValidNetwork(q.Network) && validCommitment(q.Owner) && paperInput(q.Approval, 4096) {
			return nil
		}
	case *v1.VerifyReleaseRequest:
		if paperRelease(q.Pin) && q.Size <= release.MaxComponent && q.Offset < q.Size && q.Offset%PaperChunk == 0 &&
			len(q.Chunk) == int(min(q.Size-q.Offset, PaperChunk)) && (q.Offset == 0 && len(q.Upload) == 0 || q.Offset != 0 && validCommitment(q.Upload)) {
			return nil
		}
	case *v1.VerifyActivationRequest:
		if paperRelease(q.Pin) && q.Pin.Network == "research" && validCommitment(q.Activation) && !bytes.Equal(q.Pin.Release, q.Activation) && paperInput(q.Approval, routing.MaxEnvelope) && q.SkewMs <= 86400000 {
			return nil
		}
	case *v1.ReviewPaperBuildRequest:
		if !paperSources(q.Source) {
			return ErrControl
		}
		if q.Lifetime > 0 && q.Lifetime <= 3600 && len(q.Agent)+len(q.Author)+len(q.Request) == 0 ||
			q.Lifetime == 0 && paperPins(q.Agent, q.Author) && paperInput(q.Request, 512) {
			return nil
		}
	case *v1.ProposePaperBuildRequest:
		if validCommitment(q.Review) && (q.Cancel && len(q.Approval) == 0 || !q.Cancel && paperInput(q.Approval, 4096)) {
			return nil
		}
	case *v1.VerifyPaperBuildRequest:
		if paperPacket(q.Packet) {
			return nil
		}
	case *v1.MeasureBuilderRequest:
		if paperMedia(q.Media) {
			return nil
		}
	case *v1.ApplyPaperBuildRequest:
		if !paperPacket(q.Packet) {
			return ErrControl
		}
		if q.Action == "checkpoint" && q.Media == nil && q.Workspace == "" && q.Output == "" ||
			q.Action == "qualify" && paperMedia(q.Media) && selectedPath(q.Workspace) && selectedPath(q.Output) {
			return nil
		}
	}
	return ErrControl
}

func paperDigest(raw, digest []byte) bool {
	return validCommitment(digest) && sha256.Sum256(raw) == [32]byte(digest)
}

func distinctPaperKeys(keys [][]byte, max int) bool {
	if len(keys) > max {
		return false
	}
	seen := map[[32]byte]bool{}
	for _, k := range keys {
		if !validCommitment(k) || seen[[32]byte(k)] {
			return false
		}
		seen[[32]byte(k)] = true
	}
	return true
}

func CheckPaperReply(reply proto.Message) error {
	if reply == nil || !reply.ProtoReflect().IsValid() {
		return ErrControl
	}
	switch r := reply.(type) {
	case *v1.VerifiedPlan:
		if records.ValidNetwork(r.Network) && validCommitment(r.PlanSha256) {
			return nil
		}
	case *v1.VerifiedRelease:
		if !validCommitment(r.Release) || r.Received == 0 || r.Received > release.MaxComponent {
			return ErrControl
		}
		if validCommitment(r.Upload) && r.Received%PaperChunk == 0 && r.Received < release.MaxComponent && r.Expires == 0 && len(r.Plan)+len(r.Component)+len(r.Evidence) == 0 ||
			len(r.Upload) == 0 && r.Expires > 0 && paperPins(r.Plan, r.Component, r.Evidence) {
			return nil
		}
	case *v1.VerifiedActivation:
		if !paperPins(r.Release, r.Activation) || r.ExpiresMs <= 0 || bytes.Equal(r.Release, r.Activation) {
			return ErrControl
		}
		if r.Members == 3 && r.HandoverMs == 0 && len(r.Eligible)+len(r.Sources) == 0 ||
			r.Members == 4 && r.HandoverMs > 0 && r.HandoverMs < r.ExpiresMs && distinctPaperKeys(r.Eligible, 4) && distinctPaperKeys(r.Sources, 3) {
			return nil
		}
	case *v1.PaperBuildReview:
		if r.Network == "research" && paperInput(r.Request, 512) && paperDigest(r.Request, r.Review) &&
			paperPins(r.Head, r.Agent, r.Author, r.Plan, r.Revision, r.Resource, r.Destination, r.Candidate, r.Rebuild) &&
			!bytes.Equal(r.Candidate, r.Rebuild) && r.Start > 0 && r.End > r.Start && r.End-r.Start <= 3600 &&
			r.InputSize > 0 && r.InputSize <= 256<<10 && r.Limit == 2 && r.Cpus > 0 && r.Memory > 0 && r.Scratch > 0 && r.OutputSize > 0 && r.Wall > 0 {
			return nil
		}
	case *v1.PaperProposal:
		if validCommitment(r.Review) && (len(r.Proposal) == 0 && len(r.Digest) == 0 || paperInput(r.Proposal, 8192) && paperDigest(r.Proposal, r.Digest)) {
			return nil
		}
	case *v1.VerifiedPaperBuild:
		if paperPins(r.ProposalSha256, r.Review, r.Head) {
			return nil
		}
	case *v1.BuilderMeasurement:
		if paperPins(r.Image, r.Toolchain) && r.Files > 0 && r.Files <= 2048 {
			return nil
		}
	case *v1.PaperBuildResult:
		if validCommitment(r.Head) && r.Generation > 0 && r.Generation <= math.MaxInt64 &&
			(r.Directory == "" && len(r.Component)+len(r.Record) == 0 ||
				paperPins(r.Component, r.Record) && r.Directory == "paper-"+hex.EncodeToString(r.Record)) {
			return nil
		}
	}
	return ErrControl
}
