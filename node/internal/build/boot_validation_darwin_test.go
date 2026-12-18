//go:build integration && darwin && cgo

package build

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/identity/workload"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/testkit"
)

// The two guest frames use an existing reviewed fixture. This covers signed
// admission through isolated validation, without qualifying a compiler or VM.
func TestPaperRebuildValidation(t *testing.T) {
	cacheDir := cache(t)
	ctx := t.Context()
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	core := read("../../../target/wasm32-unknown-unknown/guest/paper_index.wasm")
	component := read("../../../target/paper-index.component.wasm")
	worker := filepath.Join(testBootRoot(t), "validator")
	if err := os.WriteFile(worker, read("../../../target/debug/bunker-validator"), 0700); err != nil {
		t.Fatal(err)
	}
	sign, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	cmd := exec.CommandContext(sign, "/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", "--options", "runtime", worker)
	cmd.Env = []string{}
	if err := cmd.Run(); err != nil {
		t.Fatal("fixture signing", err)
	}
	pin := sha256.Sum256(read(worker))
	plan, env, src := project(t)
	env.Packer, env.Harness = pin, pin
	snap, err := Freeze(ctx, plan, env, src, cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	owner, private := testKey(t)
	audience, _ := testKey(t)
	agentID := workload.AgentID{8}
	agent, err := workload.NewAgent(plan.Network.Alias, agentID)
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	now := time.Unix(1800000000, 0)
	clock := testkit.NewClock(now)
	pins := PaperPins{Owner: owner, Audience: audience, Generation: 1, Author: Author{agentID, policy.Key(agent.Public())}}
	review, err := snap.NewPaperReview(pins, now.Unix()-10, now.Unix()+600, now)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := review.Propose(ctx, agent, paperGrant(t, review, private), clock)
	if err != nil {
		t.Fatal(err)
	}
	paper, err := snap.VerifyPaper(ctx, pins, review.Digest(), review.Head(), packet, clock)
	if err != nil {
		t.Fatal(err)
	}
	scratch := testBootRoot(t)
	host := testBootHost(t, scratch, false)
	validator := newRebuildValidator(worker, scratch, pin, host.capacity)
	for _, mode := range []string{"valid", "missing-tool", "wrong-validator", "wrong-pair", "cancel", "malformed"} {
		t.Run(mode, func(t *testing.T) {
			db := ledger(t, profileDir(t), audience)
			e, err := db.InitializeBuildAuthority(ctx, review.anchor, paper.SignedHead(), clock)
			if err != nil {
				t.Fatal(err)
			}
			_, first, err := paper.Admit(ctx, db, e)
			if err != nil || first == nil {
				t.Fatal("primary", err)
			}
			_, second, err := paper.AdmitRebuild(ctx, db, e, first)
			if err != nil || second == nil {
				t.Fatal("rebuild", err)
			}
			input := core
			if mode == "malformed" {
				input = append(bytes.Clone(core), 0xff)
			}
			boot := func(ticket *Ticket) *completedBoot {
				t.Helper()
				s, err := ticket.consume(ctx, e, env)
				if err != nil {
					t.Fatal(err)
				}
				console := vmimage.NewConsole()
				if _, err := fmt.Fprintf(console, "BUNKER_BUILD_CORE %s %x %s\n", console.Challenge(), sha256.Sum256(input), base64.StdEncoding.EncodeToString(input)); err != nil {
					t.Fatal(err)
				}
				frame, err := console.Finish(ctx, snap.preview.Budget.OutputBytes)
				if err != nil {
					t.Fatal(err)
				}
				return &completedBoot{admission: s, frame: frame, toolDigest: env.Toolchain}
			}
			a, b := boot(first), boot(second)
			validate, checked := validator, *paper
			work, cancel := context.WithCancel(ctx)
			defer cancel()
			var want error
			switch mode {
			case "missing-tool":
				b.toolDigest = [32]byte{}
				want = ErrEnvironment
			case "wrong-validator":
				validate = newRebuildValidator(worker, scratch, policy.Digest{7}, host.capacity)
				want = ErrEnvironment
			case "wrong-pair":
				checked.rebuild.ID[0] ^= 1
				want = policy.ErrDenied
			case "cancel":
				cancel()
				want = context.Canceled
			case "malformed":
				want = runtime.ErrProtocol
			}
			result, err := validate.validate(work, &checked, a, b)
			if !errors.Is(err, want) || (result == nil) != (want != nil) {
				t.Fatal("validation", err)
			}
			if result != nil {
				record, err := records.DecodeUnsigned[validationRecord](result.record)
				if err != nil || record.Domain != "bunker/local-paper-validation" || record.Version != 1 ||
					record.Candidate != review.Operation() || record.Rebuild != review.RebuildOperation() ||
					record.Validator != pin || record.Resource != snap.preview.Binding.Scope.Resource ||
					record.Component != sha256.Sum256(component) || record.Core != sha256.Sum256(core) ||
					!bytes.Equal(result.component, component) {
					t.Fatal("unexpected output", err)
				}
			}
			if result, err := validator.validate(ctx, paper, a, b); !errors.Is(err, vmimage.ErrMismatch) || result != nil {
				t.Fatal("replayed frames", err)
			}
			if files, err := os.ReadDir(scratch); err != nil || len(files) != 0 {
				t.Fatal("validator scratch files retained", err)
			}
		})
	}
}
