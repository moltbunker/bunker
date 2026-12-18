package paper

import "encoding/hex"

// CompactSHA256 pins the same reviewed Rust guest built with opt-level=z.
// This is an independent approval of exact bytes. It does not extend the
// unsigned desktop installation or grant any build or execution authority.
const (
	CompactSHA256 = "0786b0824767417272f9c9dfcfb10706eef1500dc5153d55de1c41a90bb94d93"
	CompactBytes  = 21584
)

// QualifiedComponent keeps size and digest inseparable. A matching pair
// still requires a valid release and independent verification of the bytes.
func QualifiedComponent(digest [32]byte, size uint32) bool {
	switch size {
	case ComponentBytes:
		return hex.EncodeToString(digest[:]) == ComponentSHA256
	case CompactBytes:
		return hex.EncodeToString(digest[:]) == CompactSHA256
	default:
		return false
	}
}
