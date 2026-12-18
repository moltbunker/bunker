//go:build integration && darwin && cgo

package leases

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
)

type stageProcess struct {
	profile string
	key     []byte
	contact p2p.Contact

	dir, worker, validator string
	fixture                fixtureRelease
	running                *stageRun
	generation             string
	crashed                bool
}

func stageFile(t *testing.T, path string, data []byte, mode os.FileMode) string {
	t.Helper()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.Write(data)
	if err := errors.Join(err, file.Close()); err != nil {
		t.Fatal(err)
	}
	return path
}

func newStageProcess(t *testing.T, f fixtureRelease, worker, validator string) *stageProcess {
	t.Helper()
	if f.pin.Network != "research" || f.pin.Generation < 2 || f.parent == nil || f.parent.pin.Generation+1 != f.pin.Generation {
		t.Fatal("expected adjacent research generations")
	}
	dir := privateDir(t)
	s := &stageProcess{dir: dir, profile: filepath.Join(dir, "profile"), fixture: f}
	// Generate the provider's own identity without opening any peer listeners.
	s.start(t, nil, "", "")
	s.stop(t)

	paper := filepath.Join(s.profile, "paper")
	if err := os.Mkdir(paper, 0700); err != nil {
		t.Fatal(err)
	}
	stageFile(t, filepath.Join(s.profile, "node.toml"), []byte("version=1\n[limits]\nmax_jobs=4\nmemory_bytes=2147483648\nstorage_bytes=536870912\ntraffic_bytes_per_second=1048576\nshutdown_ms=5000\n"), 0600)
	stageFile(t, filepath.Join(paper, "paper-index.component.wasm"), f.component, 0400)
	install := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		stageFile(t, filepath.Join(paper, filepath.Base(path)), data, 0500)
		hash := sha256.Sum256(data)
		return hex.EncodeToString(hash[:])
	}
	s.worker, s.validator = install(worker), install(validator)
	return s
}

func (s *stageProcess) flags(t *testing.T, prefix string, invite, approval []byte) []string {
	t.Helper()
	pin := s.fixture.pin
	encode := hex.EncodeToString
	return []string{"--network", pin.Network, "--invite", encode(invite),
		prefix + "worker-sha256", s.worker, prefix + "validator-sha256", s.validator,
		prefix + "plan", local(t, "paper-index.yaml"), prefix + "owner", encode(pin.Owner[:]),
		prefix + "agent", encode(pin.Agent[:]), prefix + "generation", strconv.FormatUint(pin.Generation, 10),
		prefix + "release", encode(pin.Digest[:]), prefix + "release-approval",
		stageFile(t, filepath.Join(privateDir(t), "release.hex"), []byte(encode(approval)), 0600)}
}

func (s *stageProcess) stage(t *testing.T, slot Slot) {
	t.Helper()
	s.tryStage(t, slot, "")
}

func (s *stageProcess) tryStage(t *testing.T, slot Slot, denial string) {
	t.Helper()
	standby := slot.Slot == 1 && slot.Provider != slot.Requester
	if !bytes.Equal(s.key, slot.Provider[:]) || (slot.Slot != 2 && slot.Slot != 3 && !standby) {
		t.Fatal("unexpected staging slot")
	}
	role := strconv.FormatUint(uint64(slot.Slot), 10)
	if standby {
		role = "standby"
	}
	listen := "/ip4/127.0.0.1/udp/0/quic-v1"
	if slot.Slot == 3 {
		listen = "/ip4/127.0.0.1/tcp/0"
	}
	if len(s.contact.Addrs) != 0 {
		listen = s.contact.Addrs[0]
	}
	f := s.fixture
	encode := hex.EncodeToString
	args := s.flags(t, "--stage-", slot.Requester[:], f.envelope)
	genesis, history := f.history(t)
	args = append(args,
		"--stage-history", history, "--stage-genesis", genesis, "--stage-provider", encode(s.key),
		"--stage-deployment", slot.Deployment, "--stage-job", slot.Job, "--stage-lease", slot.ID,
		"--stage-slot", role,
		"--stage-start-ms", strconv.FormatInt(slot.StartsMS, 10), "--stage-end-ms", strconv.FormatInt(slot.EndsMS, 10),
		"--stage-storage-bytes", strconv.FormatUint(slot.StorageBytes, 10),
		"--stage-traffic-bytes-per-second", strconv.FormatUint(slot.TrafficBytesPerSecond, 10))
	s.start(t, args, listen, denial)
}

func (s *stageProcess) serve(t *testing.T, listing p2p.PaperListing, digest [32]byte, reader []byte, activateID string, wantOK bool) {
	t.Helper()
	s.serveWithSelection(t, listing, digest, reader, activateID, "", wantOK)
}

func (s *stageProcess) serveWithSelection(t *testing.T, listing p2p.PaperListing, digest [32]byte, reader []byte, activateID, selection string, wantOK bool) {
	t.Helper()
	args := s.resumeFlags(t, listing, digest, reader, activateID, selection, wantOK)
	denial := ""
	if !wantOK {
		denial = "provider_resume_unavailable"
	}
	s.start(t, args, s.contact.Addrs[0], denial)
}

func (s *stageProcess) resumeFlags(t *testing.T, listing p2p.PaperListing, digest [32]byte, invite []byte, activateID, selection string, wantOK bool) []string {
	t.Helper()
	encode := hex.EncodeToString
	args := s.flags(t, "--resume-", invite, listing.Release)
	if selection != "" {
		args = append(args, "--resume-requester-selection", selection)
		if wantOK && launchWindowEnabled() {
			args = append(args, "--desktop-launch")
		}
	}
	args = append(args, "--resume-activation", encode(digest[:]), "--resume-activation-approval",
		stageFile(t, filepath.Join(privateDir(t), "activation.hex"), []byte(encode(listing.Activation)), 0600))
	var listen string
	for _, c := range listing.Contacts {
		if p2p.ValidateContact(c) != nil {
			t.Fatal("invalid loopback contact")
		}
		for _, addr := range c.Addrs {
			args = append(args, "--resume-contact", encode(c.PublicKey)+"@"+addr)
			if bytes.Equal(c.PublicKey, s.key) {
				if listen != "" {
					t.Fatal("multiple provider listeners")
				}
				listen = addr
			}
		}
	}
	if len(s.contact.Addrs) != 1 || listen != s.contact.Addrs[0] {
		t.Fatal("missing staged listener")
	}
	if activateID != "" {
		args = append(args, "--activate-staged", activateID)
	}
	return args
}

type standbyEvent struct {
	name     string
	observed time.Time
}

// Keep only the bounded startup records. os/exec drains later logs until exit.
// The startup buffer is immutable after ready closes.
type stageLog struct {
	data     []byte
	ready    chan struct{}
	complete bool
	staged   chan struct{}
	standby  chan standbyEvent
	pending  []byte
}

func (l *stageLog) Write(p []byte) (int, error) {
	const limit = 4096
	// Observe specific post-start events without keeping the log or
	// changing the immutable startup bytes read on the test goroutine.
	if l.staged != nil {
		l.pending = append(l.pending, p[:min(len(p), limit-len(l.pending))]...)
		for {
			line, tail, found := bytes.Cut(l.pending, []byte{'\n'})
			if !found {
				break
			}
			l.pending = tail
			var event struct{ Level, Msg string }
			if json.Unmarshal(line, &event) != nil || event.Level != "INFO" {
				continue
			}
			if event.Msg == "standby_retained" || event.Msg == "standby_serving" {
				select {
				case l.standby <- standbyEvent{event.Msg, time.Now()}:
				default:
				}
			}
			if event.Msg == "provider_staged" {
				close(l.staged)
				l.staged = nil
				break
			}
		}
	}
	if !l.complete {
		l.data = append(l.data, p[:min(len(p), limit-len(l.data))]...)
		if l.ready != nil && (bytes.Count(l.data, []byte{'\n'}) >= 2 || len(l.data) == limit) {
			l.complete = true
			close(l.ready)
		}
	}
	return len(p), nil
}

type stageRun struct {
	cmd     *exec.Cmd
	cancel  context.CancelFunc
	done    chan struct{}
	staged  <-chan struct{}
	standby <-chan standbyEvent
	err     error
}

func (s *stageProcess) start(t *testing.T, flags []string, listen, denial string) {
	t.Helper()
	if s.running != nil {
		t.Fatal("provider already running")
	}
	args := []string{"run", "--profile", s.profile, "--show-contact"}
	if listen != "" {
		args = append(args, "--listen", listen)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunkerd"), append(args, flags...)...)
	staged := make(chan struct{})
	standby := make(chan standbyEvent, 2)
	stdout := stageLog{ready: make(chan struct{}), staged: staged, standby: standby}
	var stderr stageLog
	cmd.Dir, cmd.Env, cmd.WaitDelay = s.dir, []string{}, time.Second
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	r := &stageRun{cmd: cmd, cancel: cancel, done: make(chan struct{}), staged: staged, standby: standby}
	go func() {
		r.err = cmd.Wait()
		close(r.done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.done:
		case <-time.After(5 * time.Second):
			t.Error("provider cleanup timeout")
		}
	})
	select {
	case <-time.After(35 * time.Second):
		t.Fatal("provider startup timeout")
	case <-r.done:
		cancel()
		var event struct{ Level, Msg, Reason string }
		if json.Unmarshal(stderr.data, &event) != nil || event.Level != "ERROR" || event.Msg != "failed" {
			t.Fatal("provider exited without failure record", r.err)
		}
		if denial == "" || cmd.ProcessState.ExitCode() != 1 || event.Reason != denial || len(stdout.data) != 0 {
			t.Fatal("unexpected provider exit", event.Reason, r.err)
		}
		return
	case <-stdout.ready:
		if denial != "" {
			t.Fatal("unexpected provider activation")
		}
	}
	var contact struct {
		Msg       string
		PublicKey string `json:"public_key"`
		Addresses []string
	}
	var ready struct {
		Msg, Generation string
		Recovered       bool
	}
	first, tail, _ := bytes.Cut(stdout.data, []byte{'\n'})
	second, _, ok := bytes.Cut(tail, []byte{'\n'})
	// A refused startup can also leave a dirty boot generation if it already
	// opened the store. A SIGKILL must always lead to recovery.
	if !ok || json.Unmarshal(first, &contact) != nil || contact.Msg != "contact" ||
		json.Unmarshal(second, &ready) != nil || ready.Msg != "ready" ||
		ready.Generation == "" || ready.Generation == s.generation || (s.crashed && !ready.Recovered) {
		t.Fatal("unexpected provider startup records")
	}
	key, err := hex.DecodeString(contact.PublicKey)
	if err != nil || !records.ValidIssuer(key) || (s.key != nil && !bytes.Equal(s.key, key)) {
		t.Fatal("provider identity changed")
	}
	if listen == "" {
		if len(contact.Addresses) != 0 {
			t.Fatal("unrequested peer listeners")
		}
		s.key = key
	} else {
		c := p2p.Contact{PublicKey: key, Addrs: contact.Addresses}
		if len(c.Addrs) != 1 || p2p.ValidateContact(c) != nil ||
			strings.HasSuffix(c.Addrs[0], "/quic-v1") != strings.HasSuffix(listen, "/quic-v1") ||
			(len(s.contact.Addrs) > 0 && c.Addrs[0] != s.contact.Addrs[0]) {
			t.Fatal("unexpected provider listener")
		}
		s.contact = c
	}
	s.running, s.generation, s.crashed = r, ready.Generation, false
}

func (s *stageProcess) stop(t *testing.T) {
	t.Helper()
	s.finish(t, false)
}

// Inspect the same idle daemon via both protocol versions. A missing gauge
// must never pass as an observed zero, even immediately after a drain.
func checkProviderActivity(t *testing.T, dir, profile, generation, state string, reserved uint32) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	for _, args := range [][]string{{"status"}, {"status", "--activity"}, {"watch", "--activity", "--once"}} {
		cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunker"), append(args, "--profile", profile)...)
		cmd.Dir, cmd.Env, cmd.WaitDelay = dir, []string{}, time.Second
		out, err := cmd.Output()
		var got struct {
			Generation, State         string
			ActiveJobs, ReservedSlots *uint32
		}
		if err != nil || json.Unmarshal(out, &got) != nil || got.Generation != generation || got.State != state || got.ActiveJobs == nil {
			t.Fatal("provider activity", args, err)
		}
		if len(args) == 1 {
			if *got.ActiveJobs != reserved || got.ReservedSlots != nil {
				t.Fatal("legacy provider occupancy", *got.ActiveJobs)
			}
		} else if *got.ActiveJobs != 0 || got.ReservedSlots == nil || *got.ReservedSlots != reserved {
			t.Fatal("idle provider breakdown", args, *got.ActiveJobs, "expected reservations", reserved)
		}
	}
}

func (s *stageProcess) checkDesktop(t *testing.T) {
	t.Helper()
	if os.Getenv("BUNKER_TEST_PROVIDER_DESKTOP") != "1" {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "apps/desktop/tests/electron.mjs", "--provider", "--capture")
	cmd.Dir, cmd.WaitDelay = local(t, "."), time.Second
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "BUNKER_TEST_PROVIDER_PROFILE=" + s.profile}
	if err := cmd.Run(); err != nil {
		t.Fatal("provider desktop check", err)
	}
	checkProviderActivity(t, s.dir, s.profile, s.generation, "STATE_READY", 2)
}

func (s *stageProcess) crash(t *testing.T) {
	t.Helper()
	s.finish(t, true)
}

func (s *stageProcess) finish(t *testing.T, crash bool) {
	t.Helper()
	r := s.running
	if r == nil {
		t.Fatal("provider not running")
	}
	if crash {
		if err := r.cmd.Process.Kill(); err != nil {
			t.Fatal("kill owned provider", err)
		}
	} else {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunker"), "stop", "--profile", s.profile)
		cmd.Dir, cmd.Env, cmd.WaitDelay = s.dir, []string{}, time.Second
		if err := cmd.Run(); err != nil {
			t.Fatal("stop provider", err)
		}
	}
	select {
	case <-r.done:
		r.cancel()
	case <-time.After(10 * time.Second):
		t.Fatal("provider exit timeout")
	}
	if crash {
		var exit *exec.ExitError
		if !errors.As(r.err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			t.Fatal("expected provider SIGKILL", r.err)
		}
	} else if r.err != nil {
		t.Fatal("provider shutdown", r.err)
	}
	s.running, s.crashed = nil, crash
}
