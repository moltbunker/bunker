//go:build darwin && arm64 && cgo

package api

import (
	"context"
	"crypto/ed25519"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"bunker.local/node/internal/profile"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"golang.org/x/sys/unix"
)

type syntheticKit struct {
	OwnerService
	key [32]byte
}

func (s syntheticKit) Recover(ctx context.Context, q *v1.RecoveryKitRequest, term *os.File) ([32]byte, error) {
	p, err := osPeer(ctx)
	if err != nil || !p.recovery.matches(term, q.TerminalDevice) || p.recovery.matches(term, q.TerminalDevice+1) {
		return [32]byte{}, ErrOwnerRefused
	}
	stale := p.recovery
	stale.started++
	if stale.matches(term, q.TerminalDevice) {
		return [32]byte{}, ErrOwnerRefused
	}
	// A separate synthetic authority inherits the verified descriptor.
	// It has no controlling terminal and never receives real recovery data.
	exe, err := os.Executable()
	if err != nil {
		return [32]byte{}, err
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRecoveryKitTerminal$")
	cmd.Env = []string{"BUNKER_TEST_KIT_SIGNER=1", "GORACE=atexit_sleep_ms=0"}
	cmd.Stdin = term
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return [32]byte{}, err
	}
	return s.key, nil
}

// The detached server must reach the verified foreground terminal of the
// caller, even though its own stdin is unrelated. No user terminal is used.
func TestRecoveryKitTerminal(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if os.Getenv("BUNKER_TEST_KIT_SIGNER") == "1" {
		original, err := unix.IoctlGetTermios(0, unix.TIOCGETA)
		if err != nil {
			t.Fatal(err)
		}
		quiet := *original
		quiet.Lflag &^= unix.ECHO | unix.ICANON
		if unix.IoctlSetTermios(0, unix.TIOCSETAF, &quiet) != nil {
			t.Fatal("synthetic terminal refused privacy mode")
		}
		defer unix.IoctlSetTermios(0, unix.TIOCSETA, original)
		if _, err := os.Stdin.WriteString("synthetic\n"); err != nil {
			t.Fatal(err)
		}
		return
	}
	if dir := os.Getenv("BUNKER_TEST_KIT_ENDPOINT"); dir != "" {
		var st unix.Stat_t
		if unix.Fstat(0, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR {
			t.Fatal("synthetic terminal not attached")
		}
		c, err := Dial(ctx, dir, "cli")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		call := func(dev uint32) (*v1.OwnerReply, error) {
			return c.RecoveryKit(ctx, &v1.RecoveryKitRequest{Header: c.Header(""), Generation: 1, Action: v1.RecoveryKitRequest_ACTION_CHECK, TerminalDevice: dev})
		}
		if _, err := call(uint32(st.Rdev) + 1); err == nil {
			t.Fatal("another device accepted")
		}
		r, err := call(uint32(st.Rdev))
		if err != nil || len(r.GetOwner()) != 32 || r.GetRequestId() != c.LastRequest() {
			t.Fatal("correct terminal denied", err)
		}
		return
	}
	p, err := profile.OpenExisting(privateEndpoint(t).dir)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	state, err := storage.Open(ctx, p.Dir())
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	server, err := Start(Config{Dir: p.Dir(), State: state, Agents: newFakeAgents(), OwnerService: syntheticKit{key: [32]byte(pub)}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(ctx)
	master, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(master)
	if err := unix.IoctlSetInt(master, unix.TIOCPTYGRANT, 0); err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlSetInt(master, unix.TIOCPTYUNLK, 0); err != nil {
		t.Fatal(err)
	}
	var name [128]byte
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(master), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&name[0]))); e != 0 {
		t.Fatal(e)
	}
	terminal, err := os.OpenFile(unix.ByteSliceToString(name[:]), os.O_RDWR|unix.O_NOCTTY|unix.O_NOFOLLOW_ANY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer terminal.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRecoveryKitTerminal$")
	cmd.Env = []string{"BUNKER_TEST_KIT_ENDPOINT=" + p.Dir(), "GORACE=atexit_sleep_ms=0"}
	cmd.Stdin = terminal
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	cmd.WaitDelay = time.Second
	if unix.SetNonblock(master, true) != nil {
		t.Fatal("set test master nonblocking")
	}
	received := make(chan string, 1)
	go func() {
		var buf [16]byte
		var line string
		for ctx.Err() == nil && len(line) < 9 {
			if n, _ := unix.Read(master, buf[:]); n > 0 {
				line += string(buf[:n])
			}
			time.Sleep(time.Millisecond)
		}
		received <- line
	}()
	if out, err := cmd.CombinedOutput(); err != nil {
		cancel()
		<-received
		t.Fatalf("test caller failed %v %s", err, out)
	}
	if line := <-received; len(line) < 9 || line[:9] != "synthetic" {
		t.Fatal("wrong terminal")
	}
}
