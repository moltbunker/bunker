// Package base exercises the EVM payment interface against a disposable
// Anvil node. It has no production endpoint, wallet keys or network selector.
package base

import (
	"errors"
	"net/http"
	"sync/atomic"
)

var (
	ErrConfig     = errors.New("invalid local BUNKER deployment pins")
	ErrChain      = errors.New("unexpected local chain or contract")
	ErrCall       = errors.New("invalid local BUNKER payment")
	ErrConflict   = errors.New("local payer nonce conflicts with payment")
	ErrUnsent     = errors.New("local payment nonce is unused")
	ErrPending    = errors.New("local payment outcome is uncertain")
	ErrReceipt    = errors.New("unverified local payment receipt")
	ErrRPC        = errors.New("invalid or unavailable local EVM response")
	ErrSignature  = errors.New("invalid payer authorization")
	ErrSponsorGas = errors.New("insufficient local sponsor gas")
)

// Config belongs to a single disposable chain. Hashes are Keccak-256,
// addresses and hashes are lowercase 0x hex, and prices are decimal wei.
type Config struct {
	Genesis       string    `json:"genesis"`
	Token         string    `json:"token"`
	TokenHash     string    `json:"token_hash"`
	Escrow        string    `json:"escrow"`
	EscrowHash    string    `json:"escrow_hash"`
	Payer         string    `json:"payer"`
	Sponsor       string    `json:"sponsor,omitempty"`
	Providers     [3]string `json:"providers"`
	HourlyPerSlot string    `json:"hourly_per_slot"`
}

// Call selects a known contract action. The caller cannot supply calldata,
// network coordinates, native value, a spender or an arbitrary signer.
type Call struct {
	Action        string        `json:"action"`
	ID            string        `json:"id"`
	Release       string        `json:"release"`
	Amount        string        `json:"amount"`
	Hours         uint32        `json:"hours"`
	Authorization Authorization `json:"authorization,omitzero"`
}

// Proposal covers the escrow action and, for paid hours, one ERC-2612
// permit. Both deadlines are Unix seconds on the local chain.
type Proposal struct {
	Nonce        uint64 `json:"nonce"`
	PermitNonce  uint64 `json:"permit_nonce"`
	Deadline     uint64 `json:"deadline"`
	Digest       string `json:"digest"`
	PermitDigest string `json:"permit_digest"`
}

// Authorization carries only signatures from the payer. The sponsor's
// transaction nonce is independent of both contract nonces.
type Authorization struct {
	Nonce           uint64 `json:"nonce"`
	PermitNonce     uint64 `json:"permit_nonce"`
	Deadline        uint64 `json:"deadline"`
	Signature       string `json:"signature"`
	PermitSignature string `json:"permit_signature"`
}

type Summary struct {
	ObservedAt    uint64    `json:"observed_at"`
	Paused        bool      `json:"paused"`
	Release       string    `json:"release"`
	Owner         string    `json:"owner"`
	Deposited     string    `json:"deposited"`
	Spent         string    `json:"spent"`
	Refunded      string    `json:"refunded"`
	StartedAt     uint64    `json:"started_at"`
	Hours         uint64    `json:"hours"`
	Status        uint64    `json:"status"`
	Providers     [3]string `json:"providers"`
	HourlyPerSlot string    `json:"hourly_per_slot"`
}

type Receipt struct {
	Hash      string `json:"hash"`
	BlockHash string `json:"block_hash"`
	Block     uint64 `json:"block"`
}

// Client serializes local submissions. The daemon owns the durable nonce
// claim and must reuse the exact same Call and nonce after a lost response.
type Client struct {
	cfg  Config
	http *http.Client
	seq  atomic.Uint64
	send chan struct{}
}
