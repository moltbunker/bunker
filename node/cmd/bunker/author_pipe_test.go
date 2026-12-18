//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func approvalPipe(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		r.Close()
		w.Close()
	})
	return r, w
}

func approvalFlags(t *testing.T, file *os.File) int {
	t.Helper()
	conn, err := file.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var flags int
	if e := conn.Control(func(fd uintptr) {
		flags, err = unix.FcntlInt(fd, unix.F_GETFL, 0)
	}); e != nil || err != nil {
		t.Fatal("cannot read file flags")
	}
	return flags
}

func inheritBlockingPipe(t *testing.T, r *os.File) {
	t.Helper()
	// Match a blocking descriptor inherited from a shell pipeline.
	if err := unix.SetNonblock(int(r.Fd()), false); err != nil {
		t.Fatal(err)
	}
	if approvalFlags(t, r)&unix.O_NONBLOCK != 0 {
		t.Fatal("expected a blocking pipe")
	}
}

func TestReadBuildApprovalFormat(t *testing.T) {
	for _, spec := range []struct {
		name string
		text string
		want []byte
	}{
		{"one", "00\n", []byte{0}},
		{"mixed", "ab01cf\n", []byte{0xab, 1, 0xcf}},
		{"limit", strings.Repeat("cd", 4096) + "\n", bytes.Repeat([]byte{0xcd}, 4096)},
		{"over-limit", strings.Repeat("cd", 4097) + "\n", nil},
		{"empty", "", nil},
		{"blank", "\n", nil},
		{"unterminated", "00", nil},
		{"odd", "aaa\n", nil},
		{"uppercase", "0A\n", nil},
		{"invalid", "0g\n", nil},
		{"prefix", " ab\n", nil},
		{"suffix", "aa \n", nil},
		{"windows", "ab\r\n", nil},
		{"nul", "aa\x00\n", nil},
		{"second", "00\n01\n", nil},
		{"blank-second", "aa\n\n", nil},
		{"trailing", "aa\n" + privateMarker, nil},
	} {
		t.Run(spec.name, func(t *testing.T) {
			r, w := approvalPipe(t)
			if spec.name == "mixed" || spec.name == "uppercase" {
				inheritBlockingPipe(t, r)
			}
			before := approvalFlags(t, r)
			if !validApprovalPipe(r) || approvalFlags(t, r) != before {
				t.Fatal("preflight rejected or changed a dedicated pipe")
			}
			// A pipe may hold less than a full line. Join the writer even
			// if the reader rejects a prefix before the last write.
			done := make(chan error, 1)
			go func() {
				_, err := io.WriteString(w, spec.text)
				w.Close()
				done <- err
			}()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			got, err := readBuildApproval(ctx, r)
			after := approvalFlags(t, r)
			r.Close()
			writeErr := <-done
			if before != after {
				t.Fatal("pipe flags changed")
			}
			if spec.want == nil {
				if got != nil || err != errInput {
					t.Fatal("expected opaque input error")
				}
			} else if err != nil || writeErr != nil || !bytes.Equal(got, spec.want) {
				t.Fatal("valid pipe approval failed")
			}
		})
	}
}

func TestReadBuildApprovalRequiresPipe(t *testing.T) {
	tmp, err := os.CreateTemp(t.TempDir(), "regular")
	if err != nil {
		t.Fatal(err)
	}
	defer tmp.Close()
	if _, err := tmp.WriteAt([]byte("ab\n"), 0); err != nil {
		t.Fatal(err)
	}
	device, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	socket := os.NewFile(uintptr(pair[0]), "socket")
	defer socket.Close()
	defer unix.Close(pair[1])
	closed, writeEnd := approvalPipe(t)
	closed.Close()
	for _, input := range []io.Reader{nil, (*os.File)(nil), strings.NewReader("ab\n"), tmp, device, socket, closed, writeEnd} {
		if validApprovalPipe(input) {
			t.Fatal("preflight accepted an invalid approval source")
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := readBuildApproval(ctx, input)
		cancel()
		if got != nil || err != errInput {
			t.Fatal("accepted invalid approval source or waited for data")
		}
	}
}

func TestReadBuildApprovalRejectsFilesystemFIFO(t *testing.T) {
	for _, name := range []string{"linked", "unlinked"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "approval")
			if err := unix.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
			r, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			w, err := os.OpenFile(path, os.O_WRONLY|unix.O_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, err = io.WriteString(w, "ab\n")
			if w.Close() != nil || err != nil {
				t.Fatal("cannot deliver test record")
			}
			if name == "unlinked" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			if validApprovalPipe(r) {
				t.Fatal("preflight accepted a filesystem FIFO")
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if got, err := readBuildApproval(ctx, r); got != nil || err != errInput {
				t.Fatal("read accepted a filesystem FIFO")
			}
			data, err := io.ReadAll(r)
			if err != nil || string(data) != "ab\n" {
				t.Fatal("refusal consumed FIFO data")
			}
		})
	}
}

func TestReadBuildApprovalCancellation(t *testing.T) {
	for _, prefix := range []string{"", "a", "ab\n"} {
		r, w := approvalPipe(t)
		if _, err := io.WriteString(w, prefix); err != nil {
			t.Fatal(err)
		}
		before := approvalFlags(t, r)
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
		start := time.Now()
		got, err := readBuildApproval(ctx, r)
		cancel()
		if got != nil || err != context.DeadlineExceeded || time.Since(start) > 500*time.Millisecond {
			t.Fatal("silent pipe must honor deadline even after LF")
		}
		if before != approvalFlags(t, r) {
			t.Fatal("cancellation changed pipe flags")
		}
		// No reader survives cancellation. A fresh complete record can
		// still be read from the same descriptor by its caller.
		if _, err := io.WriteString(w, "cd\n"); err != nil {
			t.Fatal(err)
		}
		w.Close()
		data, err := io.ReadAll(r)
		if err != nil || string(data) != "cd\n" {
			t.Fatal("reader still consuming input after cancellation")
		}
	}
	r, _ := approvalPipe(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := readBuildApproval(ctx, r); got != nil || err != context.Canceled {
		t.Fatal("expected pre-canceled context to stop read")
	}
}

func TestReadBuildApprovalBlockingStdin(t *testing.T) {
	r, w := approvalPipe(t)
	inheritBlockingPipe(t, r)
	before := approvalFlags(t, r)
	if !validApprovalPipe(r) || approvalFlags(t, r) != before {
		t.Fatal("preflight rejected or changed a blocking pipe")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := readBuildApproval(ctx, r)
		done <- err
	}()
	// Observe the inherited pipe while the reader is waiting, without
	// changing its flags or consuming any input.
	for approvalFlags(t, r)&unix.O_NONBLOCK == 0 && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; err != context.Canceled || time.Since(start) > 500*time.Millisecond {
		t.Fatal("cancellation did not interrupt a blocking pipe")
	}
	if approvalFlags(t, r) != before {
		t.Fatal("blocking pipe flags changed")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("aa\n")); !errors.Is(err, unix.EPIPE) {
		t.Fatal("read descriptor survived caller close")
	}
}
