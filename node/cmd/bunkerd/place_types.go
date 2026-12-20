//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/wasmapp"
)

// What a deploying computer asks of a node over the place protocol, and
// what the node answers. The peer is authenticated by the transport and is
// one this node invited. Every body is a closed canonical record.
const (
	placeAsk uint8 = iota + 1
	placeEnroll
	placePiece
	placeActivate
	placeStop
	placeDrop
	placeBox  // the node's signed encryption key
	placeData // who holds the agent's data key
)

const (
	placeOK uint8 = iota
	placeRefused
	placeFull // no room now. Other nodes may have some
	placeBusy // try again
)

const (
	rolePrimary = "primary"
	roleSpare   = "spare"

	placeFolder   = "places"
	placeFile     = "place.json"
	placementFile = "placement.json"
	maxPlacement  = 8192
	// A node runs one clone of an agent at a time, so it holds as many
	// clones as a computer that runs whole agents.
	maxPlaces = 192
	// Clones listen on the ports that follow the node's own.
	placePorts = 512
	// An offer nobody signed for is forgotten.
	placePending = 10 * time.Minute
	// A node keeps at most this much of programs that are still arriving.
	placeUploads = 128 << 20
	// A program travels to the node of its first clone in parts of this size.
	placeChunk = 256 << 10
)

// fleetPlace is kept beside a fleet whose clones do not all run on this
// computer. It is written once.
type fleetPlace struct {
	Version int  `json:"version"`
	Paid    bool `json:"paid,omitempty"`
	// On the deploying computer, which runs none of the clones: the node
	// of each one.
	Nodes []placedNode `json:"nodes,omitempty"`
	// On a node: what it runs for each slot, the key it checks clones with
	// and the keys the other nodes check with.
	Slots    [3]string `json:"slots"`
	Watch    string    `json:"watch,omitempty"`
	Watchers []string  `json:"watchers,omitempty"`
}

type placedNode struct {
	Key   string    `json:"key"`
	Addrs []string  `json:"addrs"`
	Watch string    `json:"watch"`
	Slots [3]string `json:"slots"`
}

func (p *fleetPlace) valid() bool {
	if p == nil || p.Version != 1 || len(p.Watchers) > 8 {
		return false
	}
	var key [32]byte
	seen := map[string]bool{}
	distinct := func(s string) bool {
		ok := !seen[s] && readerDigest(s, &key) && records.ValidIssuer(key[:])
		seen[s] = true
		return ok
	}
	for _, w := range p.Watchers {
		if !distinct(w) {
			return false
		}
	}
	held := 0
	for _, role := range p.Slots {
		if role != "" && role != rolePrimary && role != roleSpare {
			return false
		}
		if role != "" {
			held++
		}
	}
	if len(p.Nodes) == 0 {
		return held > 0 && distinct(p.Watch)
	}
	if held != 0 || p.Watch != "" || len(p.Nodes) > 6 || len(p.Watchers) != 0 {
		return false
	}
	for _, n := range p.Nodes {
		if !distinct(n.Key) || !distinct(n.Watch) || len(n.Addrs) == 0 || len(n.Addrs) > 2 {
			return false
		}
	}
	return true
}

// readPlacement returns nil for a fleet that runs here as a whole.
func readPlacement(dir string) (*fleetPlace, error) {
	if _, err := os.Lstat(filepath.Join(dir, placementFile)); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	raw, err := readFleetFile(dir, placementFile, maxPlacement)
	if err != nil {
		return nil, err
	}
	var p fleetPlace
	if json.Unmarshal(raw, &p) != nil {
		return nil, errWasmProfile
	}
	if canonical, err := json.Marshal(&p); err != nil || !bytes.Equal(canonical, raw) || !p.valid() {
		return nil, errWasmProfile
	}
	return &p, nil
}

type askMessage struct {
	Owner    [32]byte `cbor:"1,keyasint"`
	Agent    [32]byte `cbor:"2,keyasint"`
	Primary  uint64   `cbor:"3,keyasint"` // a slot from 1 to 3, or 0
	Spares   []uint64 `cbor:"4,keyasint"` // slots in rising order, none with a primary
	Memory   uint64   `cbor:"5,keyasint"`
	Size     uint32   `cbor:"6,keyasint"`
	Until    int64    `cbor:"7,keyasint"`
	Reader   [32]byte `cbor:"8,keyasint"`
	Observer [32]byte `cbor:"9,keyasint"`
	Paid     bool     `cbor:"10,keyasint,omitempty"`
}

// offerMessage names the key and the address of each clone asked for, in
// slot order, and the key this node will check the other clones with.
type offerMessage struct {
	Watch  [32]byte        `cbor:"1,keyasint"`
	Clones []wasmapp.Spare `cbor:"2,keyasint"`
}

type enrollMessage struct {
	Agent    [32]byte   `cbor:"1,keyasint"`
	Release  [32]byte   `cbor:"2,keyasint"`
	Signed   []byte     `cbor:"3,keyasint"`
	Watchers [][32]byte `cbor:"4,keyasint"`
}

// progressMessage answers an enrollment and every piece. A node that holds
// the first clone needs the program before it starts.
type progressMessage struct {
	Need bool   `cbor:"1,keyasint"`
	Next uint32 `cbor:"2,keyasint"` // the part it waits for
}

type pieceMessage struct {
	Agent [32]byte `cbor:"1,keyasint"`
	Index uint32   `cbor:"2,keyasint"`
	Data  []byte   `cbor:"3,keyasint"`
}

type signedMessage struct {
	Agent   [32]byte  `cbor:"1,keyasint"`
	Release [32]byte  `cbor:"2,keyasint"`
	Signed  []byte    `cbor:"3,keyasint"`
	Term    *paidTerm `cbor:"4,keyasint,omitempty"`
}

type agentMessage struct {
	Agent [32]byte `cbor:"1,keyasint"`
}
