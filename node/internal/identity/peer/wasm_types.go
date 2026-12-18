//go:build darwin || linux

package peer

import "errors"

const MaxWasmReadyBytes = 1024

var ErrWasmReady = errors.New("invalid or expired WASM readiness claim")

type wasmReady struct {
	Domain    string   `cbor:"1,keyasint"`
	Version   uint64   `cbor:"2,keyasint"`
	Network   string   `cbor:"3,keyasint"`
	Provider  [32]byte `cbor:"4,keyasint"`
	Release   [32]byte `cbor:"5,keyasint"`
	Component [32]byte `cbor:"6,keyasint"`
	Size      uint32   `cbor:"7,keyasint"`
	Observed  int64    `cbor:"8,keyasint"`
	Expires   int64    `cbor:"9,keyasint"`
}
