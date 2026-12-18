package vmimage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func frame(core []byte) string {
	return fmt.Sprintf("%s<challenge> %x %s\n", header, sha256.Sum256(core), base64.StdEncoding.EncodeToString(core))
}

func chunks(t *testing.T, data string) *Console {
	t.Helper()
	c := NewConsole()
	data = strings.ReplaceAll(data, "<challenge>", c.Challenge())
	for len(data) > 0 {
		step := min(131, len(data))
		n, err := c.Write([]byte(data[:step]))
		if err != nil || n != step {
			t.Fatal("write", err)
		}
		data = data[step:]
	}
	return c
}

func decode(t *testing.T, c *Console, limit uint32) *Result {
	t.Helper()
	r, err := c.Finish(t.Context(), limit)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestConsole(t *testing.T) {
	ctx := t.Context()
	core := []byte("\x00asm\x01\x00\x00\x00")
	line := frame(core)
	a, b := chunks(t, line), chunks(t, strings.TrimSuffix(line, "\n")+"\r\n")
	got, err := Match(ctx, decode(t, a, 8), decode(t, b, 8), 8)
	if err != nil || !bytes.Equal(got, core) {
		t.Fatal("valid record", err)
	}
	if got, err := a.Finish(ctx, maxCore); got != nil || !errors.Is(err, ErrOutput) {
		t.Fatal("response reused")
	}
	c := chunks(t, line)
	replay := chunks(t, string(c.raw))
	if got, err := replay.Finish(ctx, maxCore); got != nil || !errors.Is(err, ErrOutput) {
		t.Fatal("accepted replay across boots")
	}
	copyOfC := *c
	first := decode(t, c, maxCore)
	if _, err := copyOfC.Finish(ctx, maxCore); !errors.Is(err, ErrOutput) {
		t.Fatal("copied stream")
	}
	other := append(bytes.Clone(core), 0, 1, 0)
	if got, err := Match(ctx, first, decode(t, chunks(t, frame(other)), maxCore), maxCore); got != nil || !errors.Is(err, ErrMismatch) {
		t.Fatal("divergent rebuild")
	}
	refused := chunks(t, "BUNKER_BUILD_FAIL <challenge> sdk-start\n")
	old := string(refused.raw)
	if refused.Refusal() != "" {
		t.Fatal("unverified refusal")
	}
	if _, err := refused.Finish(ctx, maxCore); !errors.Is(err, ErrGuest) || refused.Refusal() != "sdk-start" {
		t.Fatal(err)
	}
	for _, bad := range []string{old, "BUNKER_BUILD_FAIL sdk-start\n", "BUNKER_BUILD_FAIL <challenge> secret\n", "BUNKER_BUILD_FAIL <challenge> setup\nnoise\n"} {
		other := chunks(t, bad)
		if _, err := other.Finish(ctx, maxCore); !errors.Is(err, ErrOutput) || other.Refusal() != "" {
			t.Fatal("unbound or malformed refusal", err)
		}
	}
	for i, s := range []string{"", line + line, "noise\n" + line, line + "x", line[:len(line)-1], line[:12] + "\n" + line[12:],
		strings.Replace(line, fmt.Sprintf("%x", sha256.Sum256(core)), strings.Repeat("0", 64), 1),
		line[:len(line)-3] + "B=\n", frame([]byte("ELF")), frame([]byte("\x00asm\x0d\x00\x01\x00")),
		"BUNKER_BUILD_FAIL secret\n", "BUNKER_BUILD_FAIL setup\r\r\n", "BUNKER_BUILD_FAIL setup\n" + line} {
		if got, err := chunks(t, s).Finish(ctx, maxCore); got != nil || !errors.Is(err, ErrOutput) {
			t.Fatal("invalid record", i, err)
		}
	}
	for _, n := range []uint32{0, 7, maxCore + 1} {
		if _, err := chunks(t, line).Finish(ctx, n); !errors.Is(err, ErrOutput) {
			t.Fatal("invalid budget", n)
		}
	}
}

func TestConsoleBudget(t *testing.T) {
	core := make([]byte, maxCore)
	copy(core, "\x00asm\x01\x00\x00\x00")
	line := frame(core)
	a, b := decode(t, chunks(t, line), maxCore), decode(t, chunks(t, line), maxCore)
	if got, err := Match(t.Context(), a, b, maxCore); err != nil || !bytes.Equal(got, core) {
		t.Fatal(err)
	}
	c := chunks(t, line)
	if _, err := c.Write([]byte("ab")); !errors.Is(err, ErrOutput) {
		t.Fatal("trailing bytes")
	}
	if _, err := c.Finish(t.Context(), maxCore); !errors.Is(err, ErrOutput) {
		t.Fatal("overflow accepted")
	}
	if _, err := c.Write([]byte(line)); !errors.Is(err, ErrOutput) {
		t.Fatal("reused failed stream")
	}
}

func TestMatchOneUse(t *testing.T) {
	line := frame([]byte("\x00asm\x01\x00\x00\x00"))
	fresh := func() *Result { return decode(t, chunks(t, line), 8) }
	for _, mode := range []string{"same", "copy", "challenge", "nil", "zero", "limit", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a, b := fresh(), fresh()
			want := ErrMismatch
			switch mode {
			case "same":
				b = a
			case "copy":
				alias := *a
				b = &alias
			case "challenge":
				b.challenge = a.challenge
			case "nil":
				b = nil
			case "zero":
				b = new(Result)
			case "limit":
				b = decode(t, chunks(t, line), 9)
			case "cancel":
				cancel()
				want = context.Canceled
			}
			if got, err := Match(ctx, a, b, 8); got != nil || !errors.Is(err, want) {
				t.Fatal("invalid pair", err)
			}
			if got, err := Match(t.Context(), a, fresh(), 8); got != nil || !errors.Is(err, ErrMismatch) {
				t.Fatal("reused candidate", err)
			}
			if got, err := Match(t.Context(), fresh(), b, 8); got != nil || !errors.Is(err, ErrMismatch) {
				t.Fatal("reused rebuild", err)
			}
		})
	}
}

func TestMatchConcurrentCopies(t *testing.T) {
	line := frame([]byte("\x00asm\x01\x00\x00\x00"))
	a, b := decode(t, chunks(t, line), 8), decode(t, chunks(t, line), 8)
	var wg sync.WaitGroup
	out := make(chan error, 16)
	for range cap(out) {
		wg.Go(func() {
			x, y := *a, *b
			core, err := Match(t.Context(), &x, &y, 8)
			if (err == nil) != (len(core) == 8) {
				t.Error("unexpected frame")
			}
			out <- err
		})
	}
	wg.Wait()
	close(out)
	success := 0
	for err := range out {
		if err == nil {
			success++
		} else if err != ErrMismatch {
			t.Fatal(err)
		}
	}
	if success != 1 {
		t.Fatal("successful claims", success)
	}
}
