package build

import (
	"context"
	"crypto/sha256"

	"bunker.local/node/internal/identity/workload"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/scheduler"
)

// Configure once from the local operator's reviewed installation. In this
// profile the packer and all seven Wasmtime cases live in the same binary.
// Reuse the validator so its workload quarantine survives successive builds.
type rebuildValidator struct {
	pin    policy.Digest
	worker *runtime.PaperValidator
}

func newRebuildValidator(path, scratch string, pin policy.Digest, capacity *scheduler.Scheduler) *rebuildValidator {
	return &rebuildValidator{pin: pin, worker: runtime.NewPaperValidator(path, pin, scratch, capacity)}
}

// Unsigned, controller-local output. Neither this record nor the component
// establishes independent execution or grants authority to sign or deploy.
type checkedPaper struct {
	component, record []byte
}

type validationRecord struct {
	_                                                             struct{} `cbor:",toarray"`
	Domain                                                        string
	Version                                                       uint64
	Network                                                       string
	Plan, Revision, Resource, Head                                policy.Digest
	Agent                                                         workload.AgentID
	Author                                                        policy.Key
	Grant, Candidate, CandidateProposal, Rebuild, RebuildProposal policy.Digest
	Image, Toolchain, Validator, Core, Component                  policy.Digest
}

func (checkedPaper) String() string     { return "[checked public component withheld]" }
func (c checkedPaper) GoString() string { return c.String() }

// Consume both frames before checking any mutable caller inputs. Only the
// exact two intents in the verified packet can reach the isolated packer.
func (v *rebuildValidator) validate(ctx context.Context, paper *VerifiedPaper, candidate, rebuild *completedBoot) (result *checkedPaper, err error) {
	core, err := matchRebuild(ctx, candidate, rebuild)
	if err != nil {
		return nil, err
	}
	p := candidate.admission.snapshot.preview
	env := p.Environment
	if v == nil || v.worker == nil || v.pin == (policy.Digest{}) || env.Packer != v.pin || env.Harness != v.pin ||
		env.Toolchain == (policy.Digest{}) || candidate.toolDigest != env.Toolchain || rebuild.toolDigest != env.Toolchain {
		return nil, ErrEnvironment
	}
	if paper == nil || p != paper.snapshot.preview || paper.anchor != candidate.admission.evaluator.Anchor() {
		return nil, policy.ErrDenied
	}
	for i, boot := range [2]*completedBoot{candidate, rebuild} {
		s := boot.admission
		proposal := paper.proposal
		if i == 1 {
			proposal = paper.rebuild
		}
		if !s.used.Load() || s.invocation.Principal != paper.author.Key ||
			s.attempt.Intent != p.Intent(paper.anchor, proposal.ID, proposal.Grant) ||
			s.attempt.ProposalHash != sha256.Sum256(proposal.Signature) {
			return nil, policy.ErrDenied
		}
	}
	// Both tickets must use the same permission. One watch can therefore
	// cover the shared evaluator, database, invocation and signed grant.
	a, b := candidate.admission, rebuild.admission
	if a.attempt.Intent.Grant != b.attempt.Intent.Grant {
		return nil, policy.ErrDenied
	}
	live, finish, err := a.watchBootAuthority(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cause := finish(); cause != nil {
			result, err = nil, cause
		}
	}()
	coreHash := sha256.Sum256(core)
	component, err := v.worker.Pack(live, core, coreHash)
	if err != nil {
		return nil, err
	}
	if len(component) > int(p.Budget.OutputBytes) {
		return nil, runtime.ErrOutput
	}
	record, err := records.Canonical(validationRecord{
		Domain: "bunker/local-paper-validation", Version: 1, Network: p.Network, Plan: p.Plan,
		Revision: p.Revision, Resource: p.Binding.Scope.Resource, Head: paper.anchor.Head,
		Agent: paper.author.ID, Author: paper.author.Key, Grant: a.attempt.Intent.Grant,
		Candidate: a.attempt.Intent.ID, CandidateProposal: a.attempt.ProposalHash,
		Rebuild: b.attempt.Intent.ID, RebuildProposal: b.attempt.ProposalHash,
		Image: env.Image, Toolchain: env.Toolchain, Validator: v.pin, Core: coreHash,
		Component: sha256.Sum256(component),
	})
	if err != nil {
		return nil, err
	}
	return &checkedPaper{component: component, record: record}, nil
}
