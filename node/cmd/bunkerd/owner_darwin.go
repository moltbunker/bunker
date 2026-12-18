//go:build darwin && arm64 && cgo

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
)

// Set by the packager after the native prompt has been signed. Neither
// the prompt nor its SHA-256 can be selected on the control socket.
var macOwnerPin string

func pinnedSibling(ctx context.Context, name, pin string) (string, error) {
	var expected [32]byte
	exe, err := os.Executable()
	if err != nil || name != filepath.Base(name) || !readerDigest(pin, &expected) {
		return "", api.ErrOwnerRefused
	}
	path := filepath.Join(filepath.Dir(exe), name)
	f, err := privatefs.OpenFile(path)
	if err != nil {
		return "", api.ErrOwnerRefused
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || before.Mode() != 0700 || before.Size() <= 0 || before.Size() > 128<<20 || !privatefs.Empty(f) {
		return "", api.ErrOwnerRefused
	}
	st := before.Sys().(*syscall.Stat_t)
	if st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || ctx.Err() != nil {
		return "", api.ErrOwnerRefused
	}
	hash := sha256.New()
	n, err := io.CopyN(hash, f, before.Size())
	if err != nil || n != before.Size() || !bytes.Equal(hash.Sum(nil), expected[:]) {
		return "", api.ErrOwnerRefused
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || after.Sys().(*syscall.Stat_t).Ctimespec != st.Ctimespec {
		return "", api.ErrOwnerRefused
	}
	return path, ctx.Err()
}

// One native prompt at a time. An opened identity is remembered for this
// daemon boot only. Every signature requires its own independent prompt.
type ownerService struct {
	profile string
	busy    sync.Mutex
	opened  map[[32]byte]ownerSelection
	prompt  func(context.Context, ...string) ([]byte, error)
}

type ownerSelection struct {
	path string
	file os.FileInfo
}

func newOwnerService(dir string) api.OwnerService {
	var pin [32]byte
	if !readerDigest(macOwnerPin, &pin) {
		return nil
	}
	return &ownerService{profile: dir, opened: make(map[[32]byte]ownerSelection), prompt: ownerPrompt}
}

type ownerOutput struct{ buf bytes.Buffer }

func (w *ownerOutput) Write(p []byte) (int, error) {
	if len(p) > 2*wasmapp.MaxReleaseBytes+1-w.buf.Len() {
		return 0, api.ErrOwnerRefused
	}
	return w.buf.Write(p)
}

func ownerPrompt(ctx context.Context, args ...string) ([]byte, error) {
	tool, err := pinnedSibling(ctx, "bunker-owner", macOwnerPin)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 110*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, args...)
	var out ownerOutput
	cmd.Env, cmd.Dir, cmd.Stdout = []string{}, "/", &out
	cmd.WaitDelay = 3 * time.Second
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 2 {
			return nil, api.ErrOwnerCancelled
		}
		return nil, api.ErrOwnerRefused
	}
	raw, err := identity.DecodeApproval(out.buf.Bytes())
	if err != nil || ctx.Err() != nil {
		return nil, api.ErrOwnerRefused
	}
	return raw, nil
}

// Only the independent authority opens the file. Check the selection and
// its identity using metadata so a replaced vault must be selected again.
func ownerFile(path string) (os.FileInfo, bool) {
	st, err := os.Lstat(path)
	if err != nil || st.Mode() != 0600 || !privatefs.RuntimeDir(filepath.Dir(path)) {
		return nil, false
	}
	meta := st.Sys().(*syscall.Stat_t)
	return st, meta.Uid == uint32(os.Geteuid()) && meta.Nlink == 1
}

func (s *ownerService) ownerPath(path string, useDefault bool) (string, error) {
	if path == "" && useDefault {
		// A launch from the app uses an empty environment. Derive a home
		// only for its standard profile, never from an unrelated account.
		home := s.profile
		for range 4 {
			home = filepath.Dir(home)
		}
		if profile.DefaultDir(home) != s.profile {
			return "", api.ErrOwnerRefused
		}
		path = filepath.Join(home, ".bunker-owner", "owner.vault")
	}
	dir := filepath.Dir(path)
	if len(path) >= 1024 || filepath.Clean(path) != path || filepath.Base(path) != "owner.vault" ||
		!(strings.HasPrefix(path, "/Users/") || strings.HasPrefix(path, "/private/tmp/") || strings.HasPrefix(path, "/private/var/folders/")) ||
		strings.Contains(strings.ToLower(path), ".asar/") || strings.IndexFunc(path, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\ufffd' }) >= 0 {
		return "", api.ErrOwnerRefused
	}
	// A profile must never contain a vault or sit under its directory.
	p, d := strings.ToLower(s.profile)+"/", strings.ToLower(dir)+"/"
	if strings.HasPrefix(p, d) || strings.HasPrefix(d, p) {
		return "", api.ErrOwnerRefused
	}
	return path, nil
}

func (s *ownerService) selection(q *v1.OpenOwnerRequest) (path, command string, err error) {
	path, err = s.ownerPath(q.Selection, q.Action == v1.OpenOwnerRequest_ACTION_SETUP)
	if err != nil {
		return "", "", err
	}
	dir := filepath.Dir(path)
	_, dirErr := os.Lstat(dir)
	_, fileErr := os.Lstat(path)
	switch q.Action {
	case v1.OpenOwnerRequest_ACTION_SETUP:
		if filepath.Base(dir) != ".bunker-owner" {
			return "", "", api.ErrOwnerRefused
		}
		if errors.Is(dirErr, os.ErrNotExist) {
			return path, "init-new", nil
		}
		if errors.Is(fileErr, os.ErrNotExist) && privatefs.RuntimeDir(dir) {
			return path, "init", nil
		}
	case v1.OpenOwnerRequest_ACTION_CREATE:
		if errors.Is(dirErr, os.ErrNotExist) {
			return path, "init-new", nil
		}
		return "", "", api.ErrOwnerRefused
	case v1.OpenOwnerRequest_ACTION_OPEN:
	default:
		return "", "", api.ErrOwnerRefused
	}
	if _, ok := ownerFile(path); !ok {
		return "", "", api.ErrOwnerRefused
	}
	return path, "public-key", nil
}

func (s *ownerService) Open(ctx context.Context, q *v1.OpenOwnerRequest) ([32]byte, error) {
	var zero [32]byte
	if !s.busy.TryLock() {
		return zero, api.ErrAgentBusy
	}
	defer s.busy.Unlock()
	path, action, err := s.selection(q)
	if err != nil {
		return zero, err
	}
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	raw, err := s.prompt(ctx, action, path)
	if err != nil {
		return zero, err
	}
	st, ok := ownerFile(path)
	if !ok || !records.ValidIssuer(raw) || ctx.Err() != nil {
		return zero, api.ErrOwnerRefused
	}
	key := [32]byte(raw)
	if len(s.opened) >= 64 {
		clear(s.opened)
	}
	s.opened[key] = ownerSelection{path, st}
	return key, nil
}

func (s *ownerService) ApproveRelease(ctx context.Context, host api.AgentHost, q *v1.OwnerAgentRequest) (*v1.Agent, error) {
	return s.approve(ctx, host, q, false)
}

func (s *ownerService) ApproveActivation(ctx context.Context, host api.AgentHost, q *v1.OwnerAgentRequest) (*v1.Agent, error) {
	return s.approve(ctx, host, q, true)
}

func (s *ownerService) approve(ctx context.Context, host api.AgentHost, q *v1.OwnerAgentRequest, activate bool) (*v1.Agent, error) {
	h, ok := host.(*agentHost)
	if !ok || len(q.Agent) != 32 || len(q.Release) != 32 || len(q.Decision) != 32 || len(q.Owner) != 32 {
		return nil, api.ErrAgentInvalid
	}
	if !s.busy.TryLock() {
		return nil, api.ErrAgentBusy
	}
	defer s.busy.Unlock()
	a, err := h.find([32]byte(q.Agent), [32]byte(q.Release))
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(pinBytes(a.record.Owner), q.Owner) || a.record.Expires <= time.Now().Unix() || sha256.Sum256(a.record.Payload) != a.release {
		return nil, api.ErrAgentState
	}
	selection, known := s.opened[[32]byte(q.Owner)]
	h.mu.Lock()
	signed, active, run := a.signed, bytes.Clone(a.activation), a.run
	h.mu.Unlock()
	// A response lost after the daemon persisted its decision is a read.
	// In particular, do not restart an agent that has since been stopped.
	action, packet := "approve-wasm", a.record.Payload
	if !activate {
		if !bytes.Equal(pinBytes(a.record.Component), q.Decision) {
			return nil, api.ErrAgentInvalid
		}
		if signed {
			return h.show(a), nil
		}
	} else {
		if len(active) != 0 {
			if !bytes.Equal(active, q.Decision) {
				return nil, api.ErrAgentInvalid
			}
			return h.show(a), nil
		}
		if !signed || run == nil {
			return nil, api.ErrAgentState
		}
		action = "activate-wasm"
		// Never accept evidence supplied by the caller. The daemon asks
		// all three primaries again and compares the reviewed activation.
		proofCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		expected, evidence, err := h.Prove(proofCtx, a.id, a.release)
		cancel()
		if err != nil || !bytes.Equal(expected[:], q.Decision) {
			return nil, api.ErrAgentState
		}
		packet = evidence
	}
	file, valid := ownerFile(selection.path)
	if !known || !valid || !os.SameFile(file, selection.file) {
		return nil, api.ErrOwnerRefused
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	approval, err := s.prompt(ctx, action, selection.path, a.record.Owner, a.record.Release, hex.EncodeToString(q.Decision), hex.EncodeToString(packet))
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// Refuse a stop, replacement or expiry during the native prompt. The
	// normal enrollment and activation handlers verify the signature.
	h.mu.Lock()
	same := !h.closed && h.agents[a.id] == a && run == a.run && time.Now().Unix() < a.record.Expires
	h.mu.Unlock()
	if !same {
		return nil, api.ErrAgentState
	}
	if activate {
		return h.Activate(ctx, a.id, a.release, approval)
	}
	return h.Enroll(ctx, a.id, a.release, approval)
}
