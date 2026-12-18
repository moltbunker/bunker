//go:build darwin || linux

package p2p

import (
	"context"

	peeridentity "bunker.local/node/internal/identity/peer"
)

// WasmService independently checks the local grant, requester, release,
// validity window and resources. A readiness claim never grants execution.
type WasmService interface {
	MatchesWasm(network string, id *peeridentity.Identity) bool
	WasmReady(ctx context.Context, requester []byte, release [32]byte) ([]byte, error)
	WasmQuery(ctx context.Context, requester []byte, q WasmRequest) ([]byte, error)
}

// WasmRequest is a public, stateless application request. Only the transport
// supplies the peer identities, listener commitment and challenge pair.
type WasmRequest struct {
	Release, Activation [32]byte
	Route               string
	Input, Approval     []byte
}

type wasmHeader struct {
	Server, Client, Requester, Provider [32]byte
	Endpoint, Release, Activation       [32]byte
	RouteSize                           uint8
	ApprovalSize                        uint16
	InputSize                           uint32
}
