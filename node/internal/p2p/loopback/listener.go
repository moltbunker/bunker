// Package loopback checks the bounded listener format. It is independent of
// host startup, transport credentials and runtime admission.
package loopback

import (
	"crypto/sha256"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"bunker.local/node/internal/records"
	ma "github.com/multiformats/go-multiaddr"
)

var ErrInvalid = errors.New("invalid listener set")

// Reach says how far a host's own and its peers' addresses may go. The zero
// value keeps everything on this computer.
type Reach uint8

const (
	// Local admits 127.0.0.1 only.
	Local Reach = iota
	// Network also admits one named IPv4 address of another computer. It
	// never admits a wildcard, so a listener binds exactly what it publishes.
	Network
)

func (r Reach) host(ip string) bool {
	if ip == "127.0.0.1" {
		return true
	}
	a, err := netip.ParseAddr(ip)
	return r == Network && err == nil && a.Is4() && a.String() == ip && a.IsGlobalUnicast() &&
		!a.IsLoopback() && a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// Valid and Parse apply the Local reach. Records and services that have not
// been widened call these and keep refusing every other address.
func Valid(addr ma.Multiaddr, listen bool) bool { return Local.Valid(addr, listen) }

func Parse(input []string, listen bool) ([]ma.Multiaddr, error) { return Local.Parse(input, listen) }

// No DNS resolution, wildcard, tunneling suffixes, peer components, alternate
// textual IP forms or arbitrary protocol stacks. Only a listener may use :0.
func (r Reach) Valid(addr ma.Multiaddr, listen bool) bool {
	if len(addr) < 2 || addr[0].Protocol().Code != ma.P_IP4 || !r.host(addr[0].Value()) {
		return false
	}
	if !listen && addr[1].Value() == "0" {
		return false
	}
	return len(addr) == 2 && addr[1].Protocol().Code == ma.P_TCP ||
		len(addr) == 3 && addr[1].Protocol().Code == ma.P_UDP && addr[2].Protocol().Code == ma.P_QUIC_V1
}

func (r Reach) Parse(input []string, listen bool) ([]ma.Multiaddr, error) {
	if len(input) < 1 || len(input) > 2 {
		return nil, ErrInvalid
	}
	out := make([]ma.Multiaddr, 0, len(input))
	for _, s := range input {
		if len(s) > 64 || !strings.HasPrefix(s, "/ip4/") {
			return nil, ErrInvalid
		}
		addr, err := ma.NewMultiaddr(s)
		if err != nil || !r.Valid(addr, listen) || addr.String() != s {
			return nil, ErrInvalid
		}
		if len(out) > 0 && out[0][1].Protocol().Code == addr[1].Protocol().Code {
			return nil, ErrInvalid
		}
		out = append(out, addr)
	}
	return out, nil
}

// Commitment binds the network, peer and complete ordered listener set.
func Commitment(network string, key []byte, addresses []string) ([32]byte, error) {
	return Local.Commitment(network, key, addresses)
}

// Commitment is the same binding for listeners within this reach. The value
// does not depend on the reach, only whether an address is taken.
func (r Reach) Commitment(network string, key []byte, addresses []string) ([32]byte, error) {
	if !records.ValidNetwork(network) || !records.ValidIssuer(key) {
		return [32]byte{}, ErrInvalid
	}
	if _, err := r.Parse(addresses, false); err != nil {
		return [32]byte{}, err
	}
	ordered := slices.Clone(addresses)
	slices.Sort(ordered)
	raw, err := records.Canonical([]any{network, key, ordered})
	if err != nil {
		return [32]byte{}, ErrInvalid
	}
	return sha256.Sum256(raw), nil
}
