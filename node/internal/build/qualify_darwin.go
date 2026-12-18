//go:build darwin && arm64 && cgo && builder_vm

package build

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/storage"
)

// Builder hosts dispatch the guard and runtime launcher before parsing
// commands. Neither child mode is a public command.
func EnterBuilderChild() {
	runtime.MaybeEnterLauncher()
	if len(os.Args) > 1 && os.Args[1] == guardMode {
		os.Exit(bootGuardMain())
	}
}

type Qualification struct {
	Profile, Workspace, Output string
	Media                      CompilerMedia
	Capacity                   *scheduler.Scheduler
}

type LocalResult struct {
	Directory         string
	Component, Record [32]byte
}

// The CLI exposes only fixed stage names. Underlying storage, path and
// process diagnostics must not be sent over the public author interface.
type QualificationError struct {
	Stage string
	cause error
}

func (e *QualificationError) Error() string { return "qualification failed during " + e.Stage }
func (e *QualificationError) Unwrap() error { return e.cause }

func separateRoots(paths ...string) bool {
	// APFS can resolve different spellings to the same directory. Check
	// identities along each chain, including ancestors of the other roots.
	roots := make([]os.FileInfo, len(paths))
	for i, path := range paths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
			return false
		}
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() {
			return false
		}
		roots[i] = info
	}
	for i, path := range paths {
		for dir := path; dir != "/"; dir = filepath.Dir(dir) {
			info, err := os.Lstat(dir)
			if err != nil || !info.IsDir() {
				return false
			}
			for j, root := range roots {
				if j != i && os.SameFile(info, root) {
					return false
				}
			}
		}
	}
	return true
}

// The console parser accepts only a bounded set of phase and exit codes.
// Never propagate raw stderr, console bytes or local process errors.
func bootFailure(stage, refusal string, err error) error {
	if refusal != "" {
		stage += " (" + refusal + ")"
	}
	return &QualificationError{stage, err}
}

func (q Qualification) host() bootHost {
	return bootHost{root: q.Workspace, capacity: q.Capacity, cpus: 2, compiler: true}
}

// Preflight has its own reservation. Recheck all media under the guardian
// in each VM attempt. A later change can still fail a charged attempt.
func (q Qualification) prepare(ctx context.Context, p Preview) (media bootMedia, validator *rebuildValidator, err error) {
	if !separateRoots(q.Profile, q.Output, q.Workspace, q.Media.Root) || filepath.Base(q.Workspace) != bootWorkspace || checkExportParent(q.Output) != nil {
		return bootMedia{}, nil, &QualificationError{"directory checks", ErrEnvironment}
	}
	env := p.Environment
	if p.Limit != 2 || env.Packer == (policy.Digest{}) || env.Packer != env.Harness {
		return bootMedia{}, nil, &QualificationError{"validator pin checks", ErrEnvironment}
	}
	live, release, err := q.host().reserve(ctx, p.Budget, "builder-preflight")
	if err != nil {
		return bootMedia{}, nil, &QualificationError{"host capacity checks", err}
	}
	defer func() {
		if e := release(nil); e != nil {
			media, validator, err = bootMedia{}, nil, &QualificationError{"host capacity checks", e}
		}
	}()
	lock, err := claimBootSlot(q.Workspace)
	if err != nil {
		return bootMedia{}, nil, &QualificationError{"workspace lock", err}
	}
	defer func() {
		if lock.Close() != nil {
			media, validator, err = bootMedia{}, nil, &QualificationError{"workspace lock", ErrEnvironment}
		}
	}()
	media, err = q.Media.verify(live, env)
	if err != nil {
		return bootMedia{}, nil, &QualificationError{"compiler media checks", err}
	}
	worker, err := runtime.OpenBuildValidator(live, q.Profile, env.Packer, q.Capacity)
	if err != nil {
		return bootMedia{}, nil, &QualificationError{"installed validator checks", err}
	}
	return media, &rebuildValidator{pin: env.Packer, worker: worker}, nil
}

// Qualify executes only a previously accepted local build policy. It never
// enrolls an identity, rotates policy, imports native caches or signs output.
// The caller holds the exclusive profile lock and provides live telemetry.
func (v *VerifiedPaper) Qualify(ctx context.Context, db *storage.Store, clock policy.Clock, q Qualification) (LocalResult, error) {
	var zero LocalResult
	if v == nil || db == nil || clock == nil || v.verifiedAt <= 0 || clock.Now().Unix() < v.verifiedAt {
		return zero, policy.ErrDenied
	}
	e, err := db.LoadBuildAuthority(ctx, v.anchor, clock)
	if err != nil {
		return zero, &QualificationError{"checkpoint lookup", err}
	}
	p := v.snapshot.preview
	media, validator, err := q.prepare(ctx, p)
	if err != nil {
		return zero, err
	}
	receipt, first, err := v.Admit(ctx, db, e)
	if err != nil {
		return zero, &QualificationError{"candidate admission", err}
	}
	if receipt.Replay || first == nil {
		return zero, ErrConsumed
	}
	candidate, refusal, err := first.runHVF(ctx, e, p.Environment, media, q.host())
	if err != nil {
		return zero, bootFailure("candidate boot", refusal, err)
	}
	receipt, second, err := v.AdmitRebuild(ctx, db, e, first)
	if err != nil {
		return zero, &QualificationError{"rebuild admission", err}
	}
	if receipt.Replay || second == nil {
		return zero, ErrConsumed
	}
	rebuild, refusal, err := second.runHVF(ctx, e, p.Environment, media, q.host())
	if err != nil {
		return zero, bootFailure("rebuild boot", refusal, err)
	}
	result, err := validator.validate(ctx, v, candidate, rebuild)
	if err != nil {
		return zero, &QualificationError{"comparison or isolated validation", err}
	}
	dir, err := result.export(ctx, q.Output, first.state.checkBootAuthority)
	if err != nil {
		return zero, &QualificationError{"local evidence export", err}
	}
	return LocalResult{Directory: dir, Component: sha256.Sum256(result.component), Record: sha256.Sum256(result.record)}, nil
}
