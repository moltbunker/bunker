package build

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync/atomic"

	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/policy"
)

// The operator supplies three independently reviewed, non-executable
// blobs. The paths never enter the recipe. V3 includes the fixed boot command
// that conveys the independently approved source revision to guest init.
type bootMedia struct {
	kernelPath, basePath, hostPath string
	kernel, base, host             [32]byte
	toolRoot                       string
	tools                          []vmimage.ToolFile
	toolDigest                     [32]byte
}

func (m bootMedia) commitment() (policy.Digest, error) {
	if m.kernel == [32]byte{} || m.base == [32]byte{} || m.host == [32]byte{} ||
		m.kernel == m.base || m.kernel == m.host || m.base == m.host {
		return policy.Digest{}, ErrEnvironment
	}
	if m.toolDigest != ([32]byte{}) {
		if m.toolDigest == m.host || m.toolDigest == m.kernel || m.toolDigest == m.base {
			return policy.Digest{}, ErrEnvironment
		}
		return digest([]any{"bunker/hvf-arm64-boot", uint64(4), m.kernel, m.base, m.host, m.toolDigest})
	}
	if m.toolRoot != "" || len(m.tools) != 0 {
		return policy.Digest{}, ErrEnvironment
	}
	return digest([]any{"bunker/hvf-arm64-boot", uint64(3), m.kernel, m.base, m.host})
}

type bootPermit struct {
	admission                               *admission
	preview                                 Preview
	host, kernel, base, payload, toolDigest [32]byte
}

type measuredBoot struct {
	launchInput
	kernel, base, host, tools []byte
	// Remains on the controller. A copied measurement cannot launch twice.
	permit *atomic.Pointer[bootPermit]
}

// Never pass cache paths to the host executable. Matching media alone do
// not qualify guest tools, host dynamic libraries or the validator.
func (s *admission) measureBoot(ctx context.Context, m bootMedia) (measuredBoot, error) {
	expected, err := m.commitment()
	if err != nil || s.snapshot.preview.Environment.Image != expected {
		return measuredBoot{}, ErrEnvironment
	}
	host, err := vmimage.ReadPinned(ctx, m.hostPath, m.host, maxHVFHost)
	if err != nil || !arm64Host(host) {
		return measuredBoot{}, errors.Join(ErrEnvironment, err)
	}
	kernel, err := vmimage.ReadPinned(ctx, m.kernelPath, m.kernel, maxHVFKernel)
	if err != nil {
		return measuredBoot{}, errors.Join(ErrEnvironment, err)
	}
	base, err := vmimage.ReadPinned(ctx, m.basePath, m.base, maxHVFBase)
	if err != nil {
		return measuredBoot{}, errors.Join(ErrEnvironment, err)
	}
	compiler := m.toolDigest != ([32]byte{})
	if err := checkBaseLayout(ctx, base, !compiler); err != nil {
		return measuredBoot{}, err
	}
	var tools []byte
	if compiler {
		if s.snapshot.preview.Environment.Toolchain != m.toolDigest {
			return measuredBoot{}, ErrEnvironment
		}
		var sum [32]byte
		tools, sum, err = vmimage.ToolArchive(ctx, m.toolRoot, m.tools)
		if err != nil || sum != m.toolDigest {
			return measuredBoot{}, errors.Join(ErrEnvironment, err)
		}
	}
	input, err := s.handoff(ctx, s.evaluator)
	if err != nil {
		return measuredBoot{}, err
	}
	permit := new(atomic.Pointer[bootPermit])
	permit.Store(&bootPermit{admission: s, preview: input.preview, host: m.host, kernel: m.kernel, base: m.base, toolDigest: m.toolDigest, payload: sha256.Sum256(input.payload)})
	return measuredBoot{launchInput: input, kernel: kernel, base: base, host: host, tools: tools, permit: permit}, nil
}

// completedBoot binds a successful supervised exit to the original local
// admission. Neither the command nor the guest supplies the attempt identity.
type completedBoot struct {
	admission  *admission
	frame      *vmimage.Result
	toolDigest [32]byte // From the measured permit. V3 refusal images leave this zero.
}

func (completedBoot) String() string     { return "[builder result withheld]" }
func (b completedBoot) GoString() string { return b.String() }

func (b *completedBoot) output() (*vmimage.Result, uint32) {
	if b == nil || b.admission == nil {
		return nil, 0
	}
	return b.frame, b.admission.snapshot.preview.Budget.OutputBytes
}

// Consume before checking cancellation or mutable launch data. No copy can
// recover the attempt after a failed check, launch or cleanup.
func (m measuredBoot) claim(ctx context.Context) (*bootPermit, error) {
	if m.permit == nil {
		return nil, ErrConsumed
	}
	p := m.permit.Swap(nil)
	if p == nil {
		return nil, ErrConsumed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := p.admission
	pins := bootMedia{kernel: p.kernel, base: p.base, host: p.host, toolDigest: p.toolDigest}
	image, err := pins.commitment()
	if err != nil || image != p.preview.Environment.Image || m.attempt != s.attempt || m.preview != p.preview || p.preview != s.snapshot.preview {
		return nil, ErrEnvironment
	}
	if err := s.checkCurrent(ctx, s.evaluator); err != nil {
		return nil, err
	}
	return p, nil
}

// matchRebuild accepts the two reserved ordinals of one local recipe in
// order. Equal bytes are input to isolated validation only. The caller must
// independently establish the trust and isolation of the rebuild.
func matchRebuild(ctx context.Context, candidate, rebuild *completedBoot) ([]byte, error) {
	// Spend any available frame even if the other boot failed.
	first, limit := candidate.output()
	second, _ := rebuild.output()
	core, err := vmimage.Match(ctx, first, second, limit)
	if err != nil {
		return nil, err
	}
	a, b := candidate.admission, rebuild.admission
	preview := a.snapshot.preview
	if preview.Limit != 2 || preview != b.snapshot.preview || a.db != b.db ||
		a.evaluator != b.evaluator || a.invocation != b.invocation ||
		a.attempt.Ordinal != 1 || b.attempt.Ordinal != 2 ||
		a.attempt.Intent.ID == b.attempt.Intent.ID || a.attempt.ProposalHash == b.attempt.ProposalHash {
		return nil, vmimage.ErrMismatch
	}
	for _, s := range []*admission{a, b} {
		if err := s.checkCurrent(ctx, s.evaluator); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return core, nil
}
