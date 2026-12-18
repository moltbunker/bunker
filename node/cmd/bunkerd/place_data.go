//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"bunker.local/node/internal/agentdata"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/records"
)

// The network every signed agent, place and data key record names.
const placeNetwork = "wasm"

// A node keeps the owner's newest record of who holds an agent's data key
// in the place folder, with its own wrapped copy when the record names it.
// The file goes with the place.
const placeDataFile = "data.cbor"

// dataMessage takes that record to one node. Wrap is empty for a node the
// record does not name.
type dataMessage struct {
	Agent  [32]byte `cbor:"1,keyasint"`
	Signed []byte   `cbor:"2,keyasint"`
	Wrap   []byte   `cbor:"3,keyasint"`
}

// replaceFleetFile swaps a private file for a new one in one step. A reader
// sees the old file or the new one, never a part of either.
func replaceFleetFile(ctx context.Context, dir, name string, data []byte) error {
	next := name + ".next"
	if err := os.Remove(filepath.Join(dir, next)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errWasmProfile
	}
	if err := saveFleetFile(ctx, dir, next, data); err != nil {
		return err
	}
	if os.Rename(filepath.Join(dir, next), filepath.Join(dir, name)) != nil || syncFolder(dir) != nil {
		return errWasmProfile
	}
	return nil
}

func readPlaceData(dir string) (dataMessage, bool) {
	raw, err := readFleetFile(dir, placeDataFile, agentdata.MaxReply)
	if err != nil {
		return dataMessage{}, false
	}
	m, err := records.DecodeUnsigned[dataMessage](raw)
	return m, err == nil
}

// nodeBox is the encryption key this node signs for itself.
func nodeBox(id *peer.Identity) ([32]byte, []byte, error) {
	signed, err := id.SignBox(placeNetwork)
	if err != nil {
		return [32]byte{}, nil, err
	}
	box, err := peer.VerifyBox(signed, placeNetwork, id.Public())
	return box, signed, err
}

// box answers with this node's signed encryption key. It is public: an
// owner checks it against the node key on the signed list before sealing
// anything to it.
func (h *placeHost) box() (uint8, []byte, error) {
	if h.id == nil {
		return placeRefused, nil, nil
	}
	_, signed, err := nodeBox(h.id)
	if err != nil {
		return placeRefused, nil, nil
	}
	return placeOK, signed, nil
}

// data takes the owner's record of who holds an agent's data key. The node
// keeps only a record that the owner of this place signed for this agent
// and that is newer than the one it has. A record that names this node must
// come with a wrapped key that opens to the key the owner signed. A record
// that does not name it replaces the stored one, and the wrapped key the
// node held goes with it.
func (h *placeHost) data(ctx context.Context, p *hostedPlace, m dataMessage) uint8 {
	var owner [32]byte
	h.mu.Lock()
	enrolled := p.release != [32]byte{}
	h.mu.Unlock()
	if h.id == nil || !enrolled || !readerDigest(p.record.Owner, &owner) {
		return placeRefused
	}
	r, digest, err := agentdata.Verify(m.Signed, owner)
	if err != nil || r.Agent != p.id || r.Network != placeNetwork {
		return placeRefused
	}
	if have, ok := readPlaceData(p.dir); ok {
		if bytes.Equal(have.Signed, m.Signed) {
			return placeOK
		}
		if old, _, err := agentdata.Verify(have.Signed, owner); err == nil && !agentdata.Newer(old, r) {
			return placeRefused
		}
	}
	box, _, err := nodeBox(h.id)
	if err != nil {
		return placeRefused
	}
	keep := dataMessage{Agent: m.Agent, Signed: m.Signed, Wrap: []byte{}}
	if r.Holder(box) >= 0 {
		if _, err := agentdata.Unwrap(h.id, placeNetwork, r, digest, m.Wrap); err != nil {
			return placeRefused
		}
		keep.Wrap = m.Wrap
	} else if len(m.Wrap) != 0 {
		return placeRefused
	}
	raw, err := records.Canonical(keep)
	if err != nil || replaceFleetFile(ctx, p.dir, placeDataFile, raw) != nil {
		return placeBusy
	}
	return placeOK
}
