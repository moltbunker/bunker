//go:build integration && darwin && cgo

package leases

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/p2p"
)

func TestDaemonBrowserAdapter(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil || !filepath.IsAbs(node) {
		t.Fatal("browser check requires an absolute Node executable")
	}
	testReaderAdapter(t, nil, func(reader *stageProcess, ctx context.Context, line []byte) string {
		return reader.checkBrowserAdapter(t, node, ctx, line)
	})
}

func testReaderAdapter(t *testing.T, extra []string, visit func(*stageProcess, context.Context, []byte) string) {
	t.Helper()
	r := newRequesterScenario(t, false)
	a, b, c := r.a, r.b, r.c
	a.reserveCLI(t, r.dep, r.selection, true)
	b.awaitStaged(t)
	c.awaitStaged(t)
	launch := r.launchCLI(t, true, r.selection, "", nil)
	raw, err := hex.DecodeString(launch.Activation)
	if err != nil || len(raw) != 32 || launch.RecoveryOnly {
		t.Fatal("invalid initial activation")
	}
	digest := [32]byte(raw)
	packet, err := hex.DecodeString(launch.Packet)
	if err != nil {
		t.Fatal("invalid activation packet")
	}
	signed := r.approve(true, digest, packet)
	r.closeOwner()
	r.launchCLI(t, true, r.selection, launch.Activation, signed)
	a.stop(t)
	b.stop(t)
	c.stop(t)

	// Only B resumes. The fresh reader gets the public approvals and B's
	// invited address, with no access to the requester's local state.
	profile, key := readerProfile(t)
	reader := &stageProcess{dir: privateDir(t), profile: profile, key: key}
	listing := p2p.PaperListing{
		Release: r.f.envelope, Activation: signed,
		Contacts: []p2p.Contact{a.contact, b.contact, c.contact},
	}
	b.serve(t, listing, digest, key, r.members[1].Slot.ID, true)
	encode := hex.EncodeToString
	record := func(name string, data []byte) string {
		return stageFile(t, filepath.Join(reader.dir, name), []byte(encode(data)+"\n"), 0600)
	}
	pin := r.f.pin
	release := encode(pin.Digest[:])
	genesis, history := r.f.history(t)
	reader.start(t, []string{
		"--network", pin.Network, "--invite", encode(b.key), "--reader-seed", encode(b.key) + "@" + b.contact.Addrs[0],
		"--reader-plan", local(t, "paper-index.yaml"), "--reader-owner", encode(pin.Owner[:]),
		"--reader-agent", encode(pin.Agent[:]), "--reader-generation", strconv.FormatUint(pin.Generation, 10),
		"--reader-release", release, "--reader-release-approval", record("release.hex", r.f.envelope),
		"--reader-genesis", genesis, "--reader-history", history,
		"--reader-activation", launch.Activation, "--reader-activation-approval", record("activation.hex", signed),
	}, "/ip4/127.0.0.1/tcp/0", "")

	uri := "bunker://" + encode(pin.Agent[:]) + "/paper-index@" + release
	flags := []string{"--public", "--profile", profile, "--generation", reader.generation, "--activation", launch.Activation}
	query := func(id string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		args := []string{"query-public", uri, "search", "search", "--id", id, "--timeout", "10s"}
		cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunker"), append(args, flags...)...)
		cmd.Dir, cmd.Env, cmd.WaitDelay = reader.dir, []string{}, time.Second
		out, err := cmd.Output()
		var row map[string]string
		if err != nil || ctx.Err() != nil || json.Unmarshal(out, &row) != nil ||
			row["request_id"] != id || row["generation"] != reader.generation || row["release_sha256"] != release ||
			row["activation_sha256"] != launch.Activation || row["reply"] != "p002\np003" {
			t.Fatal("unexpected native search result", id)
		}
	}
	query("before")
	args := append([]string{"browse-public", uri}, flags...)
	reader.runAdapter(t, append(args, extra...), visit)
	query("after")
	reader.stop(t)
	b.stop(t)
}

func (s *stageProcess) runAdapter(t *testing.T, args []string, visit func(*stageProcess, context.Context, []byte) string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 65*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunker"), args...)
	cmd.Dir, cmd.Env, cmd.WaitDelay = s.dir, []string{}, time.Second
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal("open browser adapter output")
	}
	if err := cmd.Start(); err != nil {
		t.Fatal("start browser adapter")
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()

	// The single startup line contains the disposable link. Keep it out
	// of process arguments, the environment, logs and failure messages.
	startup := time.AfterFunc(10*time.Second, cancel)
	line, err := bufio.NewReaderSize(out, 2048).ReadSlice('\n')
	if !startup.Stop() || err != nil {
		t.Fatal("browser adapter did not emit a bounded startup line")
	}
	port := visit(s, ctx, line)
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal("browser adapter exited before interrupt")
	}
	shutdown := time.AfterFunc(5*time.Second, cancel)
	err = cmd.Wait()
	if !shutdown.Stop() || err != nil || ctx.Err() != nil {
		t.Fatal("browser adapter did not exit cleanly")
	}
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		conn, err := net.DialTimeout("tcp4", "127.0.0.1:"+port, time.Second)
		if conn != nil {
			_ = conn.Close()
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			return
		}
		if time.Now().After(end) {
			t.Fatal("could not confirm browser listener shutdown")
		}
	}
}

func (s *stageProcess) checkBrowserAdapter(t *testing.T, node string, ctx context.Context, line []byte) string {
	t.Helper()
	var row map[string]string
	if json.Unmarshal(line, &row) != nil || len(row) != 3 || row["generation"] != s.generation {
		t.Fatal("invalid browser adapter startup record")
	}
	expires, err := time.Parse(time.RFC3339Nano, row["expires_at"])
	if err != nil || !expires.After(time.Now()) {
		t.Fatal("invalid browser adapter expiry")
	}
	link := regexp.MustCompile(`^http://[a-z2-7]{26}\.localhost:([1-9][0-9]{0,4})/#[a-zA-Z0-9_-]{32}$`).FindStringSubmatch(row["url"])
	if link == nil {
		t.Fatal("expected a disposable local browser origin")
	}
	if _, err := strconv.ParseUint(link[1], 10, 16); err != nil {
		t.Fatal("invalid browser adapter port")
	}

	run, stop := context.WithTimeout(ctx, 45*time.Second)
	defer stop()
	browser := exec.CommandContext(run, node, "tests/browser/reader.mjs")
	browser.Dir, browser.WaitDelay = local(t, "."), time.Second
	browser.Env = []string{"PATH=" + os.Getenv("PATH")}
	if dir := os.Getenv("BUNKER_BROWSER_SCREENSHOTS"); dir != "" {
		browser.Env = append(browser.Env, "BUNKER_BROWSER_SCREENSHOTS="+dir)
	}
	browser.Stdin = bytes.NewReader(line)
	if err := browser.Run(); err != nil || run.Err() != nil {
		t.Fatal("browser reader check failed, exit code", browser.ProcessState.ExitCode(), run.Err())
	}

	return link[1]
}
