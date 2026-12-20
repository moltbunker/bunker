package site

import (
	"crypto/sha256"
	"encoding/base32"
	"strings"
)

// These lists and their order are part of the address format. Both words
// have four letters so the complete 256-bit suffix fits in one DNS label.
var first = [...]string{"blue", "bold", "calm", "cool", "dawn", "deep", "fair", "fast", "gold", "grey", "high", "jade", "pink", "soft", "warm", "wild"}
var second = [...]string{"arch", "bird", "cove", "dune", "fern", "glen", "hill", "lake", "moon", "pine", "reef", "rock", "star", "tree", "wave", "wood"}

// Host binds the name to both signed identities. An independently signed
// release cannot claim another owner's name just by copying its agent ID.
// Clone placement, activation and the current build never enter this hash.
func Host(owner, agent [32]byte) string {
	h := sha256.New()
	h.Write([]byte("bunker/site-name/v1\x00"))
	h.Write(owner[:])
	h.Write(agent[:])
	digest := h.Sum(nil)
	suffix := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest))
	return first[digest[0]>>4] + "-" + second[digest[0]&15] + "-" + suffix + ".moltbunker.dev"
}

func URL(owner, agent [32]byte) string { return "https://" + Host(owner, agent) + "/" }
