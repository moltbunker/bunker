//go:build integration && linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/privatefs"
	"golang.org/x/sys/unix"
)

// The delegated VM test uses a fresh directory as both HOME and TMPDIR.
// Only redirect the fixed /lab fixture paths into that private workspace.
func linuxTestPath(t *testing.T, path string) string {
	t.Helper()
	root := os.Getenv("BUNKER_TEST_LINUX_LAB")
	if root == "" {
		return path
	}
	if os.Getenv("BUNKER_TEST_LINUX_DEPLOY") != "delegated" ||
		os.Getenv("HOME") != root || os.Getenv("TMPDIR") != root ||
		!regexp.MustCompile(`^/tmp/bns\.[A-Za-z0-9]{8}$`).MatchString(root) ||
		!privatefs.RuntimeDir(root) || !strings.HasPrefix(path, "/lab/") {
		t.Fatal("expected the disposable Linux service test directory")
	}
	return root + strings.TrimPrefix(path, "/lab")
}

// Drive the installed CLI in a disposable lab. Only the test controls
// the foreground PTY. Never send its contents to the test log.
func linuxTestCLI(t *testing.T, prompts func(expect func(string) string, enter func(string)), args ...string) []byte {
	t.Helper()
	return linuxTestCLIExit(t, false, prompts, args...)
}

// For a denied interactive request, require an ordinary unsuccessful exit
// after its expected review prompts. A crash or timeout never counts.
func linuxTestCLIExit(t *testing.T, deny bool, prompts func(expect func(string) string, enter func(string)), args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, linuxTestPath(t, "/lab/bunker"), args...)
	var stdout bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, io.Discard
	if prompts == nil {
		if deny {
			t.Fatal("expected a signed refusal")
		}
		if err := cmd.Run(); err != nil {
			t.Fatal("noninteractive CLI operation failed", err)
		}
		return stdout.Bytes()
	}
	master, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(master)
	if err := unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(master, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdin = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	err = cmd.Start()
	slave.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	}()
	expect := func(prompt string) string {
		t.Helper()
		var screen strings.Builder
		var b [1024]byte
		for screen.Len() < 16384 && ctx.Err() == nil {
			n, err := unix.Poll([]unix.PollFd{{Fd: int32(master), Events: unix.POLLIN}}, 500)
			if errors.Is(err, unix.EINTR) || n == 0 && err == nil {
				continue
			}
			if err != nil {
				break
			}
			read, err := unix.Read(master, b[:])
			if err != nil || read == 0 {
				break
			}
			screen.Write(b[:read])
			if strings.Contains(screen.String(), prompt) {
				return screen.String()
			}
		}
		t.Fatal("CLI stopped before the expected terminal prompt")
		return ""
	}
	enter := func(line string) {
		t.Helper()
		if n, err := unix.Write(master, []byte(line+"\n")); err != nil || n != len(line)+1 {
			t.Fatal("could not answer terminal prompt")
		}
	}
	prompts(expect, enter)
	err = cmd.Wait()
	if deny {
		var exit *exec.ExitError
		if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != 1 || stdout.Len() != 0 {
			t.Fatal("expected storage command refusal after signing")
		}
		clear(stdout.Bytes())
		return nil
	}
	if err != nil {
		t.Fatal("interactive CLI operation failed", err)
	}
	return stdout.Bytes()
}

const (
	linuxTestProfile  = "/lab/profile"
	linuxTestVault    = "/lab/keys/owner.vault"
	linuxTestRestored = "/lab/restore/owner.vault"
	linuxTestPhrase   = "synthetic isolated Linux fixture"
)

func linuxTestNode(t *testing.T) func(func(func(string) string, func(string)), ...string) []byte {
	return func(prompts func(func(string) string, func(string)), args ...string) []byte {
		t.Helper()
		return linuxTestCLI(t, prompts, append([]string{"--node", linuxTestPath(t, linuxTestProfile), "--json"}, args...)...)
	}
}

func linuxTestOwner(t *testing.T) (string, [12]string) {
	t.Helper()
	run := linuxTestNode(t)
	vault := linuxTestPath(t, linuxTestVault)
	create := func(expect func(string) string, enter func(string)) {
		expect("16 characters or more: ")
		enter(linuxTestPhrase)
		expect("Type it again: ")
		enter(linuxTestPhrase)
	}
	open := func(expect func(string) string, enter func(string)) {
		expect("Owner passphrase: ")
		enter(linuxTestPhrase)
	}
	var setup struct{ Owner, Daemon string }
	if json.Unmarshal(run(create, "setup", "--vault", vault), &setup) != nil || len(setup.Owner) != 64 || setup.Daemon != "on" {
		t.Fatal("owner setup did not start a daemon")
	}
	defer run(nil, "daemon", "stop")
	checkOwner := func(raw []byte) {
		t.Helper()
		var result struct{ Owner string }
		if json.Unmarshal(raw, &result) != nil || result.Owner != setup.Owner || bytes.Contains(raw, []byte(linuxTestPhrase)) {
			t.Fatal("wrong owner response")
		}
	}
	checkOwner(run(open, "setup", "--vault", vault))
	var kit [12]string
	checkOwner(run(func(expect func(string) string, enter func(string)) {
		open(expect, enter)
		page := expect("Press Enter when they are written down. ")
		entries := regexp.MustCompile("([0-9]{1,2})  ([a-z]+)").FindAllStringSubmatch(page, -1)
		if len(entries) != 12 {
			t.Fatal("incomplete recovery kit")
		}
		for _, match := range entries {
			i, _ := strconv.Atoi(match[1])
			if i < 1 || i > 12 || kit[i-1] != "" {
				t.Fatal("invalid kit numbering")
			}
			kit[i-1] = match[2]
		}
		enter("")
		for range 3 {
			word := regexp.MustCompile("Word ([0-9]+): ").FindStringSubmatch(expect(": "))
			if len(word) != 2 {
				t.Fatal("missing confirmation")
			}
			i, _ := strconv.Atoi(word[1])
			if i < 1 || i > 12 {
				t.Fatal("invalid confirmation")
			}
			enter(kit[i-1])
		}
	}, "kit", "make", "--vault", vault))
	words := func(expect func(string) string, enter func(string)) {
		expect("Word 1: ")
		enter(strings.Join(kit[:], " "))
	}
	checkOwner(run(func(expect func(string) string, enter func(string)) {
		open(expect, enter)
		words(expect, enter)
	}, "kit", "check", "--vault", vault))
	checkOwner(run(func(expect func(string) string, enter func(string)) {
		words(expect, enter)
		create(expect, enter)
	}, "kit", "restore", "--vault", linuxTestPath(t, linuxTestRestored)))
	t.Log("owner setup, reopen, kit creation, verification and restore passed")

	return setup.Owner, kit
}

// A VM with path-based namespace restrictions can use the lab's already
// approved foreground service for the serving phase. The installer fixture
// compares its daemon and worker to the bundle before running this test.
func linuxTestForeground(t *testing.T, path string) {
	t.Helper()
	if os.Getenv("BUNKER_TEST_LINUX_LAB") == "" ||
		!regexp.MustCompile(`^/home/[a-zA-Z0-9._-]+/bunker-vm/bunkerd[.]test$`).MatchString(path) {
		t.Fatal("expected the disposable service fixture")
	}
	dir := linuxTestPath(t, linuxTestProfile)
	daemon := exec.CommandContext(t.Context(), path, "run", "--profile", dir, "--agents")
	daemon.Env = []string{}
	daemon.Cancel = func() error { return daemon.Process.Signal(syscall.SIGTERM) }
	daemon.WaitDelay = 10 * time.Second
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = daemon.Wait() })
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	for !nodeAnswers(ctx, agentControl{dir}) {
		if ctx.Err() != nil {
			t.Fatal("delegated service did not start")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestDockerLinuxOwnerDeploy(t *testing.T) {
	mode := os.Getenv("BUNKER_TEST_LINUX_DEPLOY")
	if mode != "restricted" && mode != "delegated" {
		t.Skip("requires the disposable Linux CLI fixture")
	}
	owner, _ := linuxTestOwner(t)
	run := linuxTestNode(t)
	run(nil, "daemon", "start")
	managed := true
	defer func() {
		if managed {
			run(nil, "daemon", "stop")
		}
	}()
	var plan struct {
		Seconds  uint32 `json:"runtime_seconds"`
		Tier     string
		Deployed bool
	}
	build := []string{"deploy", linuxTestPath(t, "/lab/build"), "--name", "shift", "--input", "xyz", "--days", "2", "--tier", "minimal"}
	if json.Unmarshal(run(nil, append(build, "--plan")...), &plan) != nil || plan.Seconds != 172800 || plan.Tier != "minimal" || plan.Deployed {
		t.Fatal("unexpected preview")
	}
	var prepared agentView
	args := append(build, "--prepare-only", "--owner", owner, "--request-id", "unsigned")
	if json.Unmarshal(run(nil, args...), &prepared) != nil || prepared.State != "prepared" || prepared.Owner != owner || len(prepared.ID) != 64 {
		t.Fatal("invalid draft")
	}
	var retry agentView
	if json.Unmarshal(run(nil, args...), &retry) != nil || retry.ID != prepared.ID || retry.Release != prepared.Release {
		t.Fatal("preparation changed on retry")
	}
	run(nil, "daemon", "restart")
	restored := linuxTestPath(t, linuxTestRestored)
	if exec.CommandContext(t.Context(), linuxTestPath(t, "/lab/bunker"), "--node", linuxTestPath(t, linuxTestProfile), "--yes", "resume", prepared.ID, "--vault", restored).Run() == nil {
		t.Fatal("signed without a foreground terminal")
	}
	if mode == "restricted" {
		run(nil, "retire", prepared.ID, "--yes")
		t.Log("preview, draft retry, restart and noninteractive refusal passed. Serving requires delegation")
		return
	}
	if service := os.Getenv("BUNKER_TEST_LINUX_SERVICE"); service != "" {
		run(nil, "daemon", "stop")
		managed = false
		linuxTestForeground(t, service)
	}
	sign := func(expect func(string) string, enter func(string)) {
		for _, review := range []string{"sign this public release", "sign activation"} {
			page := expect("Owner passphrase: ")
			if !strings.Contains(page, review) || !strings.Contains(page, owner) {
				t.Fatal("signer did not show the decision")
			}
			enter(linuxTestPhrase)
		}
	}
	checkServing := func(raw []byte) agentView {
		t.Helper()
		var a agentView
		if json.Unmarshal(raw, &a) != nil || a.Owner != owner || a.State != "serving" || a.ClonesAlive != 3 || a.Activation == "" {
			t.Fatal("expected three serving clones")
		}
		var reply struct{ Reply string }
		if json.Unmarshal(run(nil, "ask", a.ID, "xyz"), &reply) != nil || reply.Reply != "abc" {
			t.Fatal("unexpected serving answer")
		}
		return a
	}
	now := checkServing(run(sign, "resume", prepared.ID, "--vault", restored, "--release", prepared.Release))
	if now.ID != prepared.ID || now.Release != prepared.Release || now.Expires != prepared.Expires {
		t.Fatal("resumption changed the release")
	}
	checkServing(run(nil, "resume", prepared.ID))
	run(nil, "retire", now.ID, "--yes")
	t.Log("preview, retry, daemon restart, owner recovery, resume and query passed")
	next := checkServing(run(func(expect func(string) string, enter func(string)) {
		expect("Owner passphrase: ")
		enter(linuxTestPhrase)
		sign(expect, enter)
	}, append(build, "--vault", linuxTestPath(t, linuxTestVault))...))
	run(nil, "retire", next.ID, "--yes")
	t.Log("direct deployment, activation, query and retirement passed")
}
