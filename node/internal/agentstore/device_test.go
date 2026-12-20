//go:build (darwin && cgo) || linux

package agentstore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/storageauth"
)

type testLink struct {
	server *service
	device digest
}

func (l testLink) call(ctx context.Context, q request) (response, error) {
	return l.server.call(ctx, l.device, q)
}

func testDevice(t *testing.T, s *service, writer digest) *Device {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(dir, 0700) != nil {
		t.Fatal("private profile")
	}
	return &Device{owner: s.owner, writer: writer, profile: dir, quota: s.quota, now: s.now, gate: make(chan struct{}, 1), remote: testLink{s, writer}}
}

func testOp(t *testing.T, d *Device, a *storageauth.Access, op Operation, want error) Result {
	t.Helper()
	r, err := d.Do(t.Context(), a, op)
	if !errors.Is(err, want) {
		t.Fatalf("%s error %v, want %v", op.Action, err, want)
	}
	return r
}

// Interrupt one request, optionally after the service accepted it. Simulate
// the caller disappearing as well so cleanup cannot reuse its canceled context.
type interruptedUpload struct {
	remote
	op     string
	after  bool
	cancel context.CancelFunc
}

func (l interruptedUpload) call(ctx context.Context, q request) (response, error) {
	if err := ctx.Err(); err != nil {
		return response{}, err
	}
	if q.Op != l.op {
		return l.remote.call(ctx, q)
	}
	if l.after {
		if _, err := l.remote.call(ctx, q); err != nil {
			return response{}, err
		}
	}
	l.cancel()
	return response{}, ctx.Err()
}

func TestInterruptedUpload(t *testing.T) {
	for _, step := range []struct {
		op    string
		after bool
	}{
		{"begin", true}, {"part", true}, {"commit", false}, {"commit", true},
	} {
		t.Run(step.op+map[bool]string{true: "-lost-reply", false: "-not-sent"}[step.after], func(t *testing.T) {
			a := testAccess(t)
			s := &service{store: &memoryBackend{values: map[string][]byte{}}, owner: a.Owner, quota: Tier("minimal"), now: time.Now, gate: make(chan struct{}, 1)}
			d := testDevice(t, s, digest{1})
			testOp(t, d, a, Operation{Action: "init", Seconds: 86400}, nil)
			path := filepath.Join(d.profile, "input")
			if err := os.WriteFile(path, []byte("complete"), 0600); err != nil {
				t.Fatal(err)
			}
			put := Operation{Action: "put", Name: "value", File: path, Revision: 1}
			normal := d.remote
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d.remote = interruptedUpload{normal, step.op, step.after, cancel}
			if _, err := d.Do(ctx, a, put); !errors.Is(err, context.Canceled) {
				t.Fatal("expected interrupted upload", err)
			}
			d.remote = normal
			if step.op == "commit" && step.after {
				testOp(t, d, a, put, ErrConflict)
			} else {
				testOp(t, d, a, put, nil)
			}
			out := filepath.Join(d.profile, "out")
			got := testOp(t, d, a, Operation{Action: "get", Name: put.Name, File: out}, nil)
			if data, err := os.ReadFile(out); err != nil || string(data) != "complete" || got.Revision != 2 {
				t.Fatal("interruption lost or duplicated the committed write")
			}
		})
	}
}

func TestDeviceRoundTrip(t *testing.T) {
	a := testAccess(t)
	now := time.Now().Truncate(time.Second)
	mem := &memoryBackend{values: map[string][]byte{}}
	s := &service{store: mem, owner: a.Owner, quota: Tier("minimal"), now: func() time.Time { return now }, gate: make(chan struct{}, 1)}
	d := testDevice(t, s, digest{1})
	alt := testDevice(t, s, digest{2})
	op := func(q Operation, e error) Result { return testOp(t, d, a, q, e) }
	testOp(t, d, testAccess(t), Operation{Action: "list"}, ErrDenied)
	op(Operation{Action: "list"}, ErrMissing)
	first := op(Operation{Action: "init", Seconds: 8 * 86400}, nil)
	if first.Warning != "" || first.Revision != 1 || first.Writer != first.Device {
		t.Fatal("first revision")
	}
	before := bytes.Clone(mem.values[prefix(a.Agent)])
	now = now.Add(24 * time.Hour)
	data := bytes.Repeat([]byte("private-payload"), 70000)
	path := filepath.Join(d.profile, "input")
	if os.WriteFile(path, data, 0600) != nil {
		t.Fatal("fixture")
	}
	put := Operation{Action: "put", Name: "research.bin", File: path, Revision: 1}
	op(put, ErrInvalid)
	put.IsFile = true
	saved := op(put, nil)
	if saved.Bytes != int64(len(data)) || saved.Revision != 2 || !strings.Contains(saved.Warning, "seven") {
		t.Fatal("upload")
	}
	op(put, ErrConflict)
	for _, b := range mem.values {
		if bytes.Contains(b, []byte(put.Name)) || bytes.Contains(b, data[:32]) {
			t.Fatal("plaintext on member")
		}
	}
	after := mem.values[prefix(a.Agent)]
	mem.values[prefix(a.Agent)] = before
	op(Operation{Action: "list"}, ErrConflict)
	mem.values[prefix(a.Agent)] = after
	ids := testOp(t, alt, nil, Operation{Action: "discover"}, nil)
	if len(ids.Agents) != 1 || ids.Agents[0] != Encode(a.Agent) {
		t.Fatal("fresh device discovery")
	}
	get := Operation{Action: "get", Name: put.Name, File: filepath.Join(alt.profile, "out")}
	for k, b := range mem.values {
		if !strings.HasSuffix(k, "/0003") {
			continue
		}
		b[0] ^= 1
		testOp(t, alt, a, get, ErrInvalid)
		if entries, e := os.ReadDir(alt.profile); e != nil || len(entries) != 1 {
			t.Fatal("incomplete download published")
		}
		b[0] ^= 1
	}
	testOp(t, alt, a, get, nil)
	testOp(t, alt, a, get, ErrInvalid)
	if out, err := os.ReadFile(get.File); err != nil || !bytes.Equal(data, out) {
		t.Fatal("recovered file")
	}
	swap := testOp(t, alt, a, Operation{Action: "recover", Revision: 2}, nil)
	if swap.Writer != ids.Device || swap.Revision != 3 {
		t.Fatal("transfer")
	}
	op(Operation{Action: "delete", Name: put.Name, Revision: 3}, ErrDenied)
	testOp(t, alt, a, Operation{Action: "handoff", Node: first.Writer, Revision: 3}, nil)
	now = now.Add(6 * 24 * time.Hour)
	if !strings.Contains(op(Operation{Action: "list"}, nil).Warning, "one day") {
		t.Fatal("expiry warning")
	}
	now = now.Add(30 * 24 * time.Hour)
	op(Operation{Action: "delete", Name: put.Name, Revision: 4}, ErrDenied)
	export := Operation{Action: "export", File: filepath.Join(d.profile, "restored")}
	op(export, nil)
	op(export, ErrInvalid)
	if out, err := os.ReadFile(filepath.Join(export.File, put.Name)); err != nil || !bytes.Equal(data, out) {
		t.Fatal("expired export")
	}
	op(Operation{Action: "renew", Seconds: 86400, Revision: 4}, nil)
	op(Operation{Action: "delete", Name: put.Name, Revision: 5}, nil)
	op(Operation{Action: "erase", Revision: 6}, nil)
	op(Operation{Action: "list"}, ErrMissing)
	if err := s.sweep(t.Context()); err != nil || len(mem.values) != 1 {
		t.Fatal("collection", err)
	}
}

func TestDeviceFileSafety(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(dir, 0700) != nil {
		t.Fatal("private profile")
	}
	path := filepath.Join(dir, "value")
	link := filepath.Join(dir, "alias")
	if os.WriteFile(path, nil, 0600) != nil {
		t.Fatal("empty fixture")
	}
	if raw, err := readSmall(path, 5); err != nil || len(raw) != 0 {
		t.Fatal("empty value")
	}
	if os.Symlink(path, link) != nil {
		t.Fatal("symlink fixture")
	}
	if _, err := readSmall(link, 5); err == nil {
		t.Fatal("symlink accepted")
	}
	if os.Link(path, link+"2") != nil {
		t.Fatal("hardlink fixture")
	}
	if _, err := readSmall(path, 5); err == nil {
		t.Fatal("hard link accepted")
	}
}
