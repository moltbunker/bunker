// Package testkit provides disposable, offline test inputs for node tests.
// Never import it in a production binary.
package testkit

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"sync"
	"testing"
	"time"
)

// Clock controls application time only. Tests and transports retain real
// deadlines, including when a scenario pauses or rewinds this clock.
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

func NewClock(epoch time.Time) *Clock { return &Clock{now: epoch.UTC()} }

func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *Clock) Advance(by time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(by)
}

// Signer holds a synthetic per-test identity. The key stays in the closure
// so that formatting a fixture does not accidentally expose its bytes.
type Signer struct {
	Public ed25519.PublicKey
	Sign   func([]byte) []byte
}

func NewSigner(t testing.TB) Signer {
	t.Helper()
	pub, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("could not generate test identity")
	}
	return Signer{Public: pub, Sign: func(data []byte) []byte {
		return ed25519.Sign(secret, data)
	}}
}

// Fixture is owned by a single test and can be used by concurrent subtests.
type Fixture struct {
	ID        string
	Profile   string
	Clock     *Clock
	Owner     Signer
	Recipient *Recipient
}

func New(t testing.TB) *Fixture {
	t.Helper()
	f := &Fixture{
		ID:      rand.Text(),
		Profile: t.TempDir(),
		Clock:   NewClock(time.Unix(1_800_000_000, 0)),
		Owner:   NewSigner(t),
	}
	if err := os.Chmod(f.Profile, 0o700); err != nil {
		t.Fatal("could not secure disposable profile")
	}
	f.Recipient = newRecipient(t, f)
	return f
}
