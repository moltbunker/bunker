//go:build (darwin && cgo) || linux

// Package secretstore holds one agent's connector credentials on its
// owner's device. Values never enter the agent's replicated state.
package secretstore

import (
	"errors"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	MaxValueBytes = 16 << 10
	MaxSecrets    = 128
	MaxGrant      = 30 * 24 * time.Hour
	maxLabel      = 64
)

// Public errors never carry names, credentials, paths or connector errors.
var (
	ErrInvalid   = errors.New("invalid secret or grant")
	ErrStorage   = errors.New("private secret store unavailable")
	ErrBusy      = errors.New("private secret store busy")
	ErrClosed    = errors.New("private secret store closed")
	ErrCapacity  = errors.New("secret count limit reached")
	ErrMissing   = errors.New("secret not found")
	ErrDenied    = errors.New("connector use denied")
	ErrConnector = errors.New("connector request failed")
)

// Info is owner-only metadata. Active means the stored grant is in its
// time window. Use additionally requires a fresh check of the peer.
type Info struct {
	Name    string
	Node    [32]byte
	Binding string
	Until   time.Time
	Active  bool
}

// Store is a handle to an existing private directory, not a cache of
// credentials. Close it once the owner operation is complete.
type Store struct {
	dir          string
	root         unix.Stat_t
	owner, agent [32]byte
	now          func() time.Time

	mu     sync.RWMutex
	key    [32]byte
	closed bool
}

type entry struct {
	node          [32]byte
	binding       string
	issued, until int64
	value         []byte
}

type vault map[string]entry
