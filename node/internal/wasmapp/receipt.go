//go:build darwin || linux

package wasmapp

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
)

// MaxReceiptBytes bounds the canonical JSON record of one local build.
const MaxReceiptBytes = 4096

// Receipt describes a local build. It is unsigned and grants no authority.
type Receipt struct {
	Profile   string `json:"profile"`
	Source    string `json:"source_sha256"`
	Image     string `json:"image_sha256"`
	Kit       string `json:"kit_sha256"`
	Route     string `json:"route"`
	Input     string `json:"input_sha256"`
	Expected  string `json:"expected_reply_sha256"`
	Core      string `json:"core_sha256,omitempty"`
	Component string `json:"component_sha256,omitempty"`
	Builds    int    `json:"matched_builds,omitempty"`
}

// ParseReceipt accepts only the exact canonical bytes of a completed build.
// The caller separately pins the digest and decides which compilers it trusts.
func ParseReceipt(raw []byte) (Receipt, error) {
	var r Receipt
	if len(raw) == 0 || len(raw) > MaxReceiptBytes || json.Unmarshal(raw, &r) != nil {
		return Receipt{}, ErrRecord
	}
	encoded, err := json.Marshal(r)
	if err != nil || !bytes.Equal(encoded, raw) || r.Profile == "" || r.Builds != 2 || !routeName.MatchString(r.Route) {
		return Receipt{}, ErrRecord
	}
	for _, value := range []string{r.Source, r.Image, r.Kit, r.Input, r.Expected, r.Core, r.Component} {
		if _, ok := Digest(value); !ok {
			return Receipt{}, ErrRecord
		}
	}
	return r, nil
}

// Digest decodes one nonzero lowercase SHA-256 value.
func Digest(value string) ([32]byte, bool) {
	var pin [32]byte
	if len(value) != 2*len(pin) {
		return pin, false
	}
	if _, err := hex.Decode(pin[:], []byte(value)); err != nil || hex.EncodeToString(pin[:]) != value || pin == [32]byte{} {
		return [32]byte{}, false
	}
	return pin, true
}
