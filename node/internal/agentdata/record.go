//go:build darwin || linux

package agentdata

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"slices"
	"strings"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/records"
)

func (r Record) valid() bool {
	if r.Domain != Domain || r.Version != 1 || !records.ValidNetwork(r.Network) || !records.ValidIssuer(r.Owner[:]) ||
		r.Agent == [32]byte{} || r.Epoch == 0 || r.Epoch > math.MaxInt64 || r.Issued <= 0 ||
		r.Holders == nil || len(r.Holders) > MaxHolders {
		return false
	}
	// The signer refuses these keys. A node refuses them too, so that it
	// never keeps a record its owner's signer could not have made.
	for i, h := range append([][32]byte{r.Key}, r.Holders...) {
		if !peer.ValidBox(h, r.Owner[:]) || i > 0 && h == r.Key {
			return false
		}
	}
	return slices.IsSortedFunc(r.Holders, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) }) &&
		len(slices.Compact(slices.Clone(r.Holders))) == len(r.Holders)
}

// Verify opens a record under an owner key the caller already trusts for
// this agent. The digest of its body names the record in each wrapped key.
func Verify(signed []byte, owner [32]byte) (Record, [32]byte, error) {
	var digest [32]byte
	if len(signed) == 0 || len(signed) > MaxSigned {
		return Record{}, digest, ErrRecord
	}
	r, err := records.OpenTyped[Record](signed, owner[:])
	if err != nil || r.Owner != owner || !r.valid() {
		return Record{}, digest, ErrRecord
	}
	body, err := records.Canonical(r)
	if err != nil {
		return Record{}, digest, ErrRecord
	}
	return r, sha256.Sum256(body), nil
}

// Split takes the signer's answer apart: the signed record, then one
// wrapped key for each holder in the record's order. Nothing is trusted
// until Verify has read the record.
func Split(raw []byte) ([]byte, [][]byte, error) {
	if len(raw) == 0 || len(raw) > MaxReply {
		return nil, nil, ErrRecord
	}
	out, err := records.DecodeUnsigned[reply](raw)
	if err != nil || len(out.Signed) == 0 || len(out.Wraps) > MaxHolders {
		return nil, nil, ErrRecord
	}
	for _, w := range out.Wraps {
		if len(w) != WrapBytes {
			return nil, nil, ErrRecord
		}
	}
	return out.Signed, out.Wraps, nil
}

// Newer reports whether next replaces have for the same agent.
func Newer(have, next Record) bool {
	return next.Owner == have.Owner && next.Agent == have.Agent && next.Network == have.Network &&
		(next.Epoch > have.Epoch || next.Epoch == have.Epoch && next.Issued > have.Issued)
}

// Holder is the place of a box among the record's holders, or -1.
func (r Record) Holder(box [32]byte) int { return slices.Index(r.Holders, box) }

// HolderArg writes holders the way the signer reads them: in rising order,
// or "-" for none.
func HolderArg(boxes [][32]byte) string {
	if len(boxes) == 0 {
		return "-"
	}
	sorted := slices.Clone(boxes)
	slices.SortFunc(sorted, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	var out strings.Builder
	for _, b := range sorted {
		out.WriteString(hex.EncodeToString(b[:]))
	}
	return out.String()
}

func wrapInfo(digest, holder [32]byte) []byte {
	return slices.Concat([]byte("bunker/agent-data/key/v1\x00"), digest[:], holder[:])
}

// Unwrap gives a holding node the agent's private key. It refuses a record
// that does not name this node's box, and a wrap that holds any key other
// than the one the owner signed. The caller clears the result's source.
func Unwrap(id *peer.Identity, network string, r Record, digest [32]byte, wrap []byte) (*ecdh.PrivateKey, error) {
	signed, err := id.SignBox(network)
	if err != nil {
		return nil, ErrRecord
	}
	box, err := peer.VerifyBox(signed, network, id.Public())
	if err != nil || r.Network != network || r.Holder(box) < 0 {
		return nil, ErrRecord
	}
	secret, err := id.OpenBoxed(wrapInfo(digest, box), wrap)
	if err != nil {
		return nil, ErrRecord
	}
	defer clear(secret)
	key, err := ecdh.X25519().NewPrivateKey(secret)
	if err != nil || !bytes.Equal(key.PublicKey().Bytes(), r.Key[:]) {
		return nil, ErrRecord
	}
	return key, nil
}
