package build

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"

	"bunker.local/node/internal/buildinput"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
)

// Snapshot keeps all contents private until admission.
type Snapshot struct {
	preview  Preview
	files    []Source
	archives []buildinput.Archive
}

func (Snapshot) String() string      { return "[build inputs withheld]" }
func (s Snapshot) GoString() string  { return s.String() }
func (s *Snapshot) Preview() Preview { return s.preview }

func digest(value any) (policy.Digest, error) {
	raw, err := records.Canonical(value)
	if err != nil {
		return policy.Digest{}, err
	}
	return sha256.Sum256(raw), nil
}

// The only admitted build profile has a fixed name. Guest init independently
// reconstructs this same revision from the files inside the VM.
func paperRevision(pins []filePin) (policy.Digest, error) {
	return digest([]any{"bunker/source-revision", uint64(1), "paper-index", pins})
}

// Freeze performs bounded local validation before touching the configured
// archive cache. No source path, URL or native build step is interpreted.
func Freeze(ctx context.Context, p manifest.Plan, env Environment, src []Source, cacheDir string) (*Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	plan, err := p.Canonical()
	if err != nil || !p.PaperProfile() || !slices.Contains(p.Author.RequestableEffects, "build") {
		return nil, ErrInput
	}
	if !records.ValidIssuer(env.Builder[:]) || env.Image == (policy.Digest{}) || env.Toolchain == (policy.Digest{}) ||
		env.Packer == (policy.Digest{}) || env.Harness == (policy.Digest{}) {
		return nil, ErrEnvironment
	}

	files, pins, size, err := freezeSource(ctx, src)
	if err != nil {
		return nil, err
	}
	// A changed builder, grant, test budget or policy cannot reset the
	// revision quota. Inputs are sorted independently of submission order.
	revision, err := paperRevision(pins)
	if err != nil {
		return nil, err
	}
	destination, err := digest([]any{"bunker/build-destination", uint64(1), p.Author.PublishTarget, env.Builder})
	if err != nil {
		return nil, err
	}
	archives, err := buildinput.Dependencies(ctx, files[0].Data, cacheDir)
	if err != nil {
		return nil, fmt.Errorf("freeze dependency cache: %w", err)
	}
	archivePins := make([]filePin, len(archives))
	for i, a := range archives {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		archivePins[i] = filePin{a.Name, uint32(len(a.Data)), sha256.Sum256(a.Data)}
	}
	spec := recipe{
		Domain: "bunker/public-build", Version: 1, Plan: sha256.Sum256(plan), Revision: revision,
		Inputs: pins, Archives: archivePins, Image: env.Image, Toolchain: env.Toolchain, Packer: env.Packer, Harness: env.Harness,
		Compiler: "rust-1.93.0", Target: "wasm32-unknown-unknown", Profile: "guest",
		Output: p.Build.Artifact, Checks: p.Build.RequiredChecks, Limit: p.Author.MaxBuildsPerRevision,
		Budget: Budget{CPUs: 2, MemoryBytes: 1536 << 20, ScratchBytes: 1536 << 20, OutputBytes: 2 << 20, WallSeconds: 600},
	}
	resource, err := digest(spec)
	if err != nil {
		return nil, err
	}
	b := policy.Binding{
		Scope:   policy.Scope{Binding: "build", Operation: policy.Build, Class: policy.Public, Resource: resource, Destination: destination},
		Maximum: policy.Limits{InputBytes: size}, Phases: policy.Plan | policy.Admission | policy.Invocation,
	}
	preview := Preview{Network: p.Network.Alias, Plan: spec.Plan, Revision: revision, Limit: spec.Limit, Budget: spec.Budget, Environment: env, Binding: b}
	return &Snapshot{preview, files, archives}, nil
}
