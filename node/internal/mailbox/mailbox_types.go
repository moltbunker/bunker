// Package mailbox carries an authenticated private submission through two
// independently pinned storage providers. Neither provider receives a box key.
package mailbox

import (
	"crypto"
	"crypto/ecdh"
	"errors"
	"sync"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/storage"
)

const MaxBody = 24 << 10

var (
	ErrEnvelope = errors.New("invalid mailbox envelope")
	ErrInactive = errors.New("mailbox slot inactive")
	ErrDenied   = errors.New("mailbox operation not authorized")
)

// Slot is installed out of band on the two providers and endpoints. The
// selector is fresh random data unrelated to private names or plaintext.
type Slot struct {
	Network   string        `cbor:"1,keyasint"`
	Token     [32]byte      `cbor:"2,keyasint"`
	Uploader  policy.Key    `cbor:"3,keyasint"`
	Collector policy.Key    `cbor:"4,keyasint"`
	Providers [2]policy.Key `cbor:"5,keyasint"`
	Starts    int64         `cbor:"6,keyasint"`
	Ends      int64         `cbor:"7,keyasint"`
}

// Channel is the private, independently authenticated endpoint configuration.
// Ed25519 sender, receipt issuer, policy audience and X25519 keys are distinct.
type Channel struct {
	Slot         Slot          `cbor:"1,keyasint"`
	Agent        policy.Digest `cbor:"2,keyasint"`
	Sender       policy.Key    `cbor:"3,keyasint"`
	Owner        policy.Key    `cbor:"4,keyasint"`
	Recipient    policy.Key    `cbor:"5,keyasint"`
	RecipientBox [32]byte      `cbor:"6,keyasint"`
	ReturnBox    [32]byte      `cbor:"7,keyasint"`
}

type message struct {
	Domain  string        `cbor:"1,keyasint"`
	Version uint64        `cbor:"2,keyasint"`
	Channel Channel       `cbor:"3,keyasint"`
	ID      string        `cbor:"4,keyasint"`
	Expires int64         `cbor:"5,keyasint"`
	Digest  policy.Digest `cbor:"6,keyasint"`
}

type submission struct {
	Message message `cbor:"1,keyasint"`
	Body    []byte  `cbor:"2,keyasint"`
}

type confirmation struct {
	Domain   string  `cbor:"1,keyasint"`
	Version  uint64  `cbor:"2,keyasint"`
	Message  message `cbor:"3,keyasint"`
	Revision uint64  `cbor:"4,keyasint"`
}

// A second sealed copy records what was sent, so a restarted endpoint
// need not trust a relay, recreate its HPKE ciphertext or keep plaintext.
type saved struct {
	Domain   string  `cbor:"1,keyasint"`
	Version  uint64  `cbor:"2,keyasint"`
	Message  message `cbor:"3,keyasint"`
	Revision uint64  `cbor:"4,keyasint"`
	Wire     []byte  `cbor:"5,keyasint"`
}

type endpoint struct {
	channel Channel
	db      *storage.Store
	signer  crypto.Signer
	box     *ecdh.PrivateKey
	clock   *clock
}

type Sender struct{ local *endpoint }
type Owner struct {
	local  *endpoint
	writer *storage.PrivateInbox
}

// Confirmation is only returned after verifying the owner's sealed signature
// against the sender's retained request and persisting that decision.
type Confirmation struct {
	ID       string
	Digest   policy.Digest
	Revision uint64
}

type clock struct {
	mu     sync.Mutex
	source policy.Clock
	last   int64
}
