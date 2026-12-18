//go:build darwin || linux

// Package peer holds the provider's Ed25519 transport identity. It grants no
// owner authority. Its local seed and pin are readable by the operating user.
// A process running as that user can replace both or delete the directory.
package peer

import (
	"crypto/ed25519"
	"fmt"
	"io"
	"sync"
)

// Identity never exports a private key or an arbitrary signing oracle.
// Copies share the same close state.
type Identity struct {
	state *keyState
}

type keyState struct {
	mu      sync.Mutex
	private ed25519.PrivateKey
	bound   bool
}

// Format applies to both pointer and value forms, including Go-syntax output.
func (Identity) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "[peer identity]") }

// Public returns an independent copy, or nil after Close.
func (id *Identity) Public() ed25519.PublicKey {
	if id == nil || id.state == nil {
		return nil
	}
	s := id.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.private == nil {
		return nil
	}
	return s.private.Public().(ed25519.PublicKey)
}

// Close clears the retained key. Go cannot guarantee the erasure of compiler,
// runtime or future transport copies. Close the transport first.
func (id *Identity) Close() error {
	if id == nil || id.state == nil {
		return nil
	}
	s := id.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bound {
		return ErrBound
	}
	clear(s.private)
	s.private = nil
	return nil
}
