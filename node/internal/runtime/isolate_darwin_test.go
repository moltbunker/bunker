//go:build integration && cgo

package runtime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	MaybeEnterLauncher()
	os.Exit(m.Run())
}

func TestMacSameUserBoundary(t *testing.T) {
	dir := scratch(t)
	path := hardenFixture(t, ".build/bin/isolation-probe")
	binary, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	img := workerImage{binary: path, pin: sha256.Sum256(binary), scratch: dir}
	profile, err := os.MkdirTemp("/private/tmp", "bunker-control-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(profile)
	fields := []string{filepath.Join(profile, "control.canary"), filepath.Join(profile, "signer.canary"), filepath.Join(profile, "write.canary"), filepath.Join(profile, "control.sock")}
	for _, file := range fields[:2] {
		if err := os.WriteFile(file, []byte("synthetic-public-canary"), 0600); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(file)
		if _, err := os.ReadFile(file); err != nil {
			t.Fatal("control canary not readable by test owner")
		}
	}
	defer os.Remove(fields[2])
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: fields[3], Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	control, err := net.DialTimeout("unix", fields[3], time.Second)
	if err != nil {
		t.Fatal("socket not reachable by test owner")
	}
	_ = control.Close()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	fields = append(fields, tcp.Addr().String())
	conn, err := net.DialTimeout("tcp4", tcp.Addr().String(), time.Second)
	if err != nil {
		t.Fatal("tcp listener not reachable by test owner")
	}
	_ = conn.Close()
	t.Setenv("BUNKER_FIXTURE", "not inherited")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	p, err := img.prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.cleanup()
	if len(p.cmd.Env) != 0 || len(p.cmd.ExtraFiles) != 0 {
		t.Fatal("ambient state exposed")
	}
	// Emulate a daemon started with an inherited non-CLOEXEC descriptor.
	// EOF before we unblock the worker proves no writer survived exec.
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	spare, err := unix.FcntlInt(writer.Fd(), unix.F_DUPFD, 256)
	writer.Close()
	if err != nil {
		t.Fatal(err)
	}
	in, err := p.cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	stdout, err := p.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	err = p.cmd.Start()
	unix.Close(spare)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if p.cmd.ProcessState == nil {
			cancel()
			_ = p.cmd.Wait()
		}
	}()
	r := bufio.NewReader(stdout)
	if line, err := r.ReadSlice('\n'); err != nil || string(line) != "ready\n" {
		t.Fatal("worker startup")
	}
	if err := reader.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := reader.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatal("ambient descriptor inherited")
	}
	if _, err := io.WriteString(in, strings.Join(fields, "\n")); err != nil {
		t.Fatal(err)
	}
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(io.LimitReader(r, 128))
	if err == nil {
		err = p.cmd.Wait()
	}
	if err != nil || !bytes.Equal(out, []byte("isolated\n")) {
		t.Fatalf("mandatory macOS checks failed: %v", err)
	}
	if _, err := os.Lstat(fields[2]); !os.IsNotExist(err) {
		t.Fatal("worker wrote a profile file")
	}
	if err := p.cleanup(); err != nil {
		t.Fatal(err)
	}
	if p.usage.PeakRSSBytes == 0 {
		t.Fatal("missing process usage")
	}
	if hardened(t.Context(), localFile(t, ".build/bin/isolation-probe")) {
		t.Fatal("unhardened worker accepted")
	}
}
