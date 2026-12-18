package vmimage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"sync"
)

const (
	maxCore    = 2 << 20
	header     = "BUNKER_BUILD_CORE "
	failed     = "BUNKER_BUILD_FAIL "
	maxConsole = len(header) + 2*(2*sha256.Size+1) + ((maxCore+2)/3)*4 + 2
)

var (
	ErrOutput   = errors.New("invalid or excessive builder response")
	ErrGuest    = errors.New("builder reported failure")
	ErrMismatch = errors.New("builder outputs differ")
	reason      = regexp.MustCompile("^(setup|source|vendor|config|limits|privileges|scratch|cleanup|timeout|tinygo-(source|abi)|(sdk|paper|core|rust|typescript|javascript|python|tinygo)-(workdir|output|timeout|start|library|space|permissions|missing|dependencies|registry|sysroot|link|linker|signal|exit-[0-9]{1,3}))$")
)

// Console receives the serial output of one disposable boot. The launcher
// owns the deadline, process exit and cleanup. Cancel the VM on write error.
// Copies share one stream and one completion. Use a single writer.
type Console struct {
	*serial
}

type serial struct {
	challenge [32]byte
	raw       []byte
	done      bool
	refusal   string
}

// Result holds one decoded frame. Only Match can release bytes, and copies
// share the consumption flag. This is local state, never a remote attestation.
type Result struct {
	challenge [32]byte
	limit     uint32
	core      []byte
	spent     *bool
}

func (Result) String() string     { return "[builder result withheld]" }
func (r Result) GoString() string { return r.String() }

// Each local launch gets a private response channel and an independent
// public challenge. Echoing the challenge prevents accidental cross-boot
// replay. It cannot prove the identity or behavior of a remote provider.
func NewConsole() *Console {
	c := &Console{new(serial)}
	rand.Read(c.challenge[:])
	return c
}

func (c *Console) Challenge() string {
	if c == nil || c.serial == nil {
		return ""
	}
	return hex.EncodeToString(c.challenge[:])
}

// Fresh rejects a partial frame or a spent challenge before VM creation.
// The launcher must retain exclusive ownership for the entire boot.
func (c *Console) Fresh() bool {
	return c != nil && c.serial != nil && c.challenge != [32]byte{} && len(c.raw) == 0 && !c.done
}

// Discard invalidates all copies after a failed launch or abnormal exit.
func (c *Console) Discard() {
	if c != nil && c.serial != nil {
		*c.serial = serial{done: true}
	}
}

// Refusal returns only an allowlisted reason from a completed, challenge-
// bound refusal. Never surface untrusted serial output or compiler logs.
func (c *Console) Refusal() string {
	if c == nil || c.serial == nil {
		return ""
	}
	return c.refusal
}

func (c *Console) Write(data []byte) (int, error) {
	if c == nil || c.serial == nil {
		return 0, ErrOutput
	}
	if c.done || len(data) > maxConsole-len(c.raw) {
		c.done = true
		c.raw = nil
		return 0, ErrOutput
	}
	c.raw = append(c.raw, data...)
	return len(data), nil
}

func (c Console) String() string   { return "[builder console withheld]" }
func (c Console) GoString() string { return c.String() }

// Finish accepts exactly one record after a successful VM exit. Neither a
// valid digest nor the Wasm magic qualifies the bytes for execution.
func (c *Console) Finish(ctx context.Context, limit uint32) (*Result, error) {
	if c == nil || c.serial == nil {
		return nil, ErrOutput
	}
	raw, used := c.raw, c.done
	c.raw, c.done = nil, true
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if used || c.challenge == ([32]byte{}) || limit == 0 || limit > maxCore || !bytes.HasSuffix(raw, []byte{'\n'}) {
		return nil, ErrOutput
	}
	line := bytes.TrimSuffix(raw[:len(raw)-1], []byte{'\r'})
	if bytes.IndexAny(line, "\r\n") >= 0 {
		return nil, ErrOutput
	}
	if msg, found := bytes.CutPrefix(line, []byte(failed)); found {
		category, bound := bytes.CutPrefix(msg, []byte(c.Challenge()+" "))
		if bound && len(category) <= 32 && reason.Match(category) {
			c.refusal = string(category)
			return nil, ErrGuest
		}
		return nil, ErrOutput
	}
	body, ok := bytes.CutPrefix(line, []byte(header))
	if !ok {
		return nil, ErrOutput
	}
	body, ok = bytes.CutPrefix(body, []byte(c.Challenge()+" "))
	const hexSize = 2 * sha256.Size
	if !ok || len(body) <= hexSize+1 || body[hexSize] != ' ' {
		return nil, ErrOutput
	}
	encoded := body[hexSize+1:]
	encoding := base64.StdEncoding.Strict()
	if len(encoded) > encoding.EncodedLen(int(limit)) || len(encoded)%4 != 0 {
		return nil, ErrOutput
	}
	core := make([]byte, encoding.DecodedLen(len(encoded)))
	n, err := encoding.Decode(core, encoded)
	if err != nil || n > int(limit) || !bytes.HasPrefix(core[:n], []byte("\x00asm\x01\x00\x00\x00")) {
		return nil, ErrOutput
	}
	core = core[:n]
	sum := sha256.Sum256(core)
	if !bytes.Equal(body[:hexSize], hex.AppendEncode(nil, sum[:])) {
		return nil, ErrOutput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &Result{challenge: c.challenge, limit: limit, core: core, spent: new(bool)}, nil
}

// Claim both flags together so competing copies cannot each take half a
// pair. Never hold the lock during decoding, comparison or policy checks.
var resultMu sync.Mutex

func (r *Result) consumeLocked() bool {
	if r == nil || r.spent == nil || *r.spent {
		return false
	}
	*r.spent = true
	return true
}

// Match consumes both decoded results even on failure. The controller must
// establish which VM ran each build, validate the artifact and run trusted fixtures.
// Matching two copies of a message is never proof of a rebuild.
func Match(ctx context.Context, candidate, rebuild *Result, limit uint32) ([]byte, error) {
	resultMu.Lock()
	a, b := candidate.consumeLocked(), rebuild.consumeLocked()
	resultMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !a || !b || candidate.challenge == rebuild.challenge ||
		candidate.limit != limit || rebuild.limit != limit || !bytes.Equal(candidate.core, rebuild.core) {
		return nil, ErrMismatch
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return rebuild.core, nil
}
