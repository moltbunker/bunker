//go:build darwin && cgo && integration

package workflow

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
)

type liveNode struct {
	f                *fixture
	root, generation string
	reviewBin        string
	cmd              *exec.Cmd
	log              bytes.Buffer
	serial           atomic.Uint64
}

func (n *liveNode) binary(name string) string {
	if n.reviewBin != "" {
		return filepath.Join(n.reviewBin, name)
	}
	return filepath.Join(n.root, ".build/workflow-bin", name)
}

func (n *liveNode) start(t *testing.T) {
	t.Helper()
	f := n.f
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	t.Cleanup(cancel)
	args := []string{"run", "--profile", f.dir,
		"--owner", hex.EncodeToString(f.enroll.Owner[:]), "--owner-network", f.enroll.Network, "--workflow-sha256", hex.EncodeToString(f.pin[:])}
	if n.reviewBin != "" {
		args = append(args, "--desktop-review")
	}
	cmd := exec.CommandContext(ctx, n.binary("bunkerd"), args...)
	cmd.Env = []string{}
	cmd.Stderr = &n.log
	stdout, err := cmd.StdoutPipe()
	check(t, err)
	check(t, cmd.Start())
	n.cmd = cmd
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	line, err := bufio.NewReader(io.LimitReader(stdout, 4096)).ReadBytes('\n')
	var boot struct{ Msg, Generation string }
	if err != nil || json.Unmarshal(line, &boot) != nil || boot.Msg != "ready" || boot.Generation == "" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		var failure struct{ Reason string }
		if json.Unmarshal(n.log.Bytes(), &failure) == nil {
			switch failure.Reason {
			case "control_unavailable", "workflow_unavailable", "identity_unavailable", "storage_unavailable", "invalid_profile":
				t.Fatal("workflow boot failed", failure.Reason)
			}
		}
		t.Fatal("workflow boot failed", err)
	}
	n.generation = boot.Generation
}

func (n *liveNode) exit(t *testing.T, crash bool) {
	t.Helper()
	if crash {
		check(t, n.cmd.Process.Kill())
	} else {
		check(t, n.cmd.Process.Signal(os.Interrupt))
	}
	err := n.cmd.Wait()
	if (err != nil) != crash || bytes.Contains(n.log.Bytes(), []byte(privateMarker)) {
		t.Fatal("exit or log redaction failed")
	}
}

type cliStatus struct{ Operation, Binding, Phase, Reply string }

func (n *liveNode) cli(ctx context.Context, action string, id policy.Digest, packet []byte) (cliStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	op := hex.EncodeToString(id[:])
	cmd := exec.CommandContext(ctx, n.binary("bunker"), "workflow", action,
		"--profile", n.f.dir, "--operation", op, "--generation", n.generation, "--id", fmt.Sprintf("op-%d", n.serial.Add(1)))
	cmd.Env = []string{}
	if packet != nil {
		cmd.Stdin = strings.NewReader(hex.EncodeToString(packet) + "\n")
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if strings.Contains(stderr.String(), privateMarker) || bytes.Contains(raw, []byte(privateMarker)) {
		return cliStatus{}, fmt.Errorf("private marker in diagnostics")
	}
	if err != nil {
		if len(raw) == 0 && (strings.Contains(stderr.String(), "control request denied") || strings.Contains(stderr.String(), "control request conflicts")) {
			return cliStatus{}, ErrDenied
		}
		return cliStatus{}, fmt.Errorf("CLI failed during %s: %w", action, err)
	}
	var status cliStatus
	if json.Unmarshal(raw, &status) != nil || status.Operation != op {
		return cliStatus{}, fmt.Errorf("invalid reply for %s", action)
	}
	return status, nil
}

func (n *liveNode) want(t *testing.T, action string, q Call, packet []byte, phase, output string) {
	t.Helper()
	got, err := n.cli(t.Context(), action, q.Operation, packet)
	if phase == "denied" && err == ErrDenied {
		return
	}
	if err != nil || got.Phase != phase || got.Binding != q.Binding || got.Reply != hex.EncodeToString([]byte(output)) {
		t.Fatalf("%s %s expected %s, got %s (%v)", q.Binding, action, phase, got.Phase, err)
	}
}

type endpoint struct {
	calls    atomic.Int32
	receipts chan []byte
}

// These are disposable recipients. The daemon still makes a real TLS 1.3
// call over a private Unix socket, with the enrolled certificate and grant.
func (f *fixture) serve(t *testing.T, name, reply string, lose bool) *endpoint {
	t.Helper()
	spent := filepath.Join(f.dir, "recipient-"+name)
	check(t, os.Mkdir(spent, 0700))
	path := filepath.Join(f.dir, name+".sock")
	listener, err := net.Listen("unix", path)
	check(t, err)
	check(t, os.Chmod(path, 0600))
	done := make(chan struct{})
	server := &endpoint{receipts: make(chan []byte, 8)}
	config := &tls.Config{Certificates: []tls.Certificate{f.cert[name]}, MinVersion: tls.VersionTLS13}
	t.Cleanup(func() { listener.Close(); <-done })
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			func() {
				defer conn.Close()
				if conn.SetDeadline(time.Now().Add(4*time.Second)) != nil {
					return
				}
				pipe := tls.Server(conn, config)
				var head [4]byte
				if _, err := io.ReadFull(pipe, head[:]); err != nil {
					return
				}
				size := binary.BigEndian.Uint32(head[:])
				if size == 0 || size > 40960 {
					return
				}
				raw := make([]byte, size)
				if _, err = io.ReadFull(pipe, raw); err != nil {
					return
				}
				call, err := RedeemDelivery(t.Context(), f.enroll, name, raw, wallClock{}, spent)
				if err != nil || (name == Repository && call.Input != "HEAD") || (name != Repository && call.Input != privateMarker) {
					t.Error("recipient denied request")
					return
				}
				server.calls.Add(1)
				body, err := records.Canonical(Completion{"bunker/workflow-completion", 1, sha256.Sum256(raw), []byte(reply)})
				if err != nil {
					t.Error("could not encode fixture reply")
					return
				}
				packet, err := records.Seal(f.receipt[name], body)
				if err != nil {
					t.Error("could not sign fixture reply")
					return
				}
				select {
				case server.receipts <- packet:
				default:
					t.Error("too many attempts")
				}
				if lose {
					return
				}
				binary.BigEndian.PutUint32(head[:], uint32(len(packet)))
				if _, err = pipe.Write(append(head[:], packet...)); err != nil {
					t.Error("fixture delivery failed")
				}
			}()
		}
	}()
	return server
}

func TestWorkflowLocalControl(t *testing.T) {
	f := newFixture(t)
	root, err := filepath.Abs("../../..")
	check(t, err)
	n := &liveNode{f: f, root: root}
	n.start(t)
	initial := n.generation
	model, mail, repo := f.call(t, 0, 1), f.call(t, 1, 2), f.call(t, 2, 3)
	prompt, message, read := f.signed(t, model), f.signed(t, mail), f.signed(t, repo)
	n.want(t, "submit", model, prompt, Queued, "")
	n.want(t, "dispatch", model, nil, Queued, "")
	n.want(t, "submit", mail, message, Pending, "")
	n.want(t, "dispatch", mail, nil, Pending, "")
	n.want(t, "approve", mail, f.approve(t, f.signed(t, f.call(t, 1, 20))), "denied", "")
	n.want(t, "approve", mail, f.approve(t, message), Queued, "")
	other := model
	other.Input = "changed payload"
	n.want(t, "submit", model, f.signed(t, other), "denied", "")
	excessive := f.call(t, 0, 4)
	excessive.ReplyBytes = 65
	n.want(t, "submit", excessive, f.signed(t, excessive), "denied", "")
	n.want(t, "submit", repo, read, Queued, "")
	n.exit(t, false)
	n.start(t)
	if initial == n.generation {
		t.Fatal("boot generation failed to advance")
	}
	n.want(t, "status", mail, nil, Queued, "")
	ai := f.serve(t, Model, "summary", false)
	email := f.serve(t, Email, "sent", true)
	repository := f.serve(t, Repository, "revision", false)
	n.want(t, "dispatch", model, nil, Completed, "summary")
	n.want(t, "dispatch", model, nil, Completed, "summary")
	n.want(t, "dispatch", repo, nil, Completed, "revision")
	n.want(t, "dispatch", mail, nil, Uncertain, "")
	n.want(t, "dispatch", mail, nil, Uncertain, "")
	// No clean shutdown may be necessary to preserve an attempt.
	n.exit(t, true)
	n.start(t)
	n.want(t, "status", mail, nil, Uncertain, "")
	n.want(t, "dispatch", mail, nil, Uncertain, "")
	var receipt []byte
	select {
	case receipt = <-email.receipts:
	case <-time.After(2 * time.Second):
		t.Fatal("email recipient did not retain the signed completion")
	}
	wrong := bytes.Clone(receipt)
	wrong[len(wrong)-1] ^= 1
	n.want(t, "reconcile", mail, wrong, "denied", "")
	n.want(t, "status", model, nil, Completed, "summary")
	if ai.calls.Load() != 1 || email.calls.Load() != 1 || repository.calls.Load() != 1 {
		t.Fatal("wrong number of recipient actions")
	}

	// The signed synthetic packet is staged privately for the Node SDK,
	// never put on a process command line or sent to a hosted service.
	next := f.call(t, 0, 33)
	awaiting := f.call(t, 1, 34)
	scheduled := f.call(t, 0, 35)
	scheduled.Version, scheduled.NotBefore = 2, time.Now().Add(2*time.Minute).Unix()
	example, err := json.Marshal(map[string]string{"generation": n.generation,
		"operation": hex.EncodeToString(next.Operation[:]), "request": hex.EncodeToString(f.signed(t, next)),
		"pending": hex.EncodeToString(awaiting.Operation[:]), "message": hex.EncodeToString(f.signed(t, awaiting)),
		"timer": hex.EncodeToString(scheduled.Operation[:]), "schedule": hex.EncodeToString(f.signed(t, scheduled)),
		"mail": hex.EncodeToString(mail.Operation[:]), "receipt": hex.EncodeToString(receipt)})
	check(t, err)
	check(t, os.WriteFile(filepath.Join(f.dir, "synthetic.json"), example, 0600))
	cmd := exec.CommandContext(t.Context(), filepath.Join(root, "node_modules/.bin/vitest"), "run", "tests/sdk/workflow.integration.test.ts")
	cmd.Dir = root
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + f.dir, "BUNKER_TEST_WORKFLOW=" + f.dir, "CI=1"}
	if out, err := cmd.CombinedOutput(); err != nil || !bytes.Contains(out, []byte("workflow.integration.test.ts")) || ai.calls.Load() != 2 {
		if bytes.Contains(out, []byte(privateMarker)) || bytes.Contains(out, []byte(hex.EncodeToString([]byte(privateMarker)))) {
			t.Fatal("SDK diagnostics contained private input")
		}
		t.Fatalf("SDK integration failed (%v) %.900s", err, out)
	}
	n.want(t, "reconcile", mail, receipt, Completed, "sent")
	n.want(t, "status", awaiting, nil, Pending, "")
	n.want(t, "status", scheduled, nil, Cancelled, "")
	if email.calls.Load() != 1 || repository.calls.Load() != 1 {
		t.Fatal("SDK repeated an effect")
	}
	n.exit(t, false)
}

func TestWorkflowScheduledRestart(t *testing.T) {
	f := newFixture(t)
	root, err := filepath.Abs("../../..")
	check(t, err)
	n := &liveNode{f: f, root: root}
	n.start(t)
	due := time.Now().Add(65 * time.Second).Unix()
	model := f.call(t, 0, 41)
	model.Version, model.NotBefore = 2, due
	signed := f.signed(t, model)
	n.want(t, "submit", model, signed, "denied", "")
	n.want(t, "schedule", model, signed, Queued, "")
	n.want(t, "dispatch", model, nil, Queued, "")
	blocked := model
	blocked.Operation[0]++
	n.want(t, "schedule", blocked, f.signed(t, blocked), Queued, "")
	n.want(t, "cancel", blocked, nil, Cancelled, "")
	mail := f.call(t, 1, 43)
	mail.Version, mail.NotBefore = 2, due
	message := f.signed(t, mail)
	n.want(t, "schedule", mail, message, Pending, "")
	n.want(t, "approve", mail, f.approve(t, message), Queued, "")
	manual := f.call(t, 2, 44)
	n.want(t, "schedule", manual, f.signed(t, manual), "denied", "")
	n.want(t, "submit", manual, f.signed(t, manual), Queued, "")
	n.want(t, "cancel", manual, nil, "denied", "")
	n.exit(t, true)
	select {
	case <-time.After(time.Until(time.Unix(due, 0))):
	case <-t.Context().Done():
		t.Fatal("test stopped before the timer deadline")
	}
	repo := f.serve(t, Repository, "revision", false)
	email := f.serve(t, Email, "sent", true)
	n.start(t)
	n.want(t, "cancel", blocked, nil, Cancelled, "")
	n.want(t, "schedule", model, signed, Queued, "")
	n.want(t, "status", model, nil, Queued, "")
	var receipt []byte
	select {
	case receipt = <-email.receipts:
	case <-time.After(5 * time.Second):
		t.Fatal("overdue timer did not resume")
	}
	n.want(t, "cancel", mail, nil, "denied", "")
	n.want(t, "status", mail, nil, Uncertain, "")
	forged := bytes.Clone(receipt)
	forged[len(forged)-1] ^= 1
	n.want(t, "reconcile", mail, forged, "denied", "")
	ai := f.serve(t, Model, "summary", false)
	for deadline := time.Now().Add(8 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		got, err := n.cli(t.Context(), "status", model.Operation, nil)
		check(t, err)
		if got.Phase == Completed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("queued timer did not find the returning connector")
		}
	}
	n.want(t, "cancel", model, nil, "denied", "")
	n.exit(t, false)
	n.start(t)
	n.want(t, "schedule", model, signed, Completed, "summary")
	n.want(t, "status", blocked, nil, Cancelled, "")
	n.want(t, "dispatch", mail, nil, Uncertain, "")
	n.want(t, "reconcile", mail, receipt, Completed, "sent")
	n.want(t, "status", manual, nil, Queued, "")
	n.exit(t, false)
	if ai.calls.Load() != 1 || email.calls.Load() != 1 || repo.calls.Load() != 0 {
		t.Fatal("incorrect number of scheduled deliveries")
	}
}
