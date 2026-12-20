package base

import (
	"encoding/hex"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

const (
	domainType    = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
	sponsoredType = "Sponsored(address payer,address sponsor,uint256 nonce,uint256 deadline,bytes32 callHash)"
	permitType    = "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"
)

// RecoverAddress expects an already formed digest (EIP-712 or personal
// message) and a canonical, low-S Ethereum r || s || v signature.
func RecoverAddress(digest, signature string) (string, error) {
	if !pin(digest, 32) || !pin(signature, 65) {
		return "", ErrSignature
	}
	hash, _ := hex.DecodeString(digest[2:])
	raw, _ := hex.DecodeString(signature[2:])
	var s secp256k1.ModNScalar
	if (raw[64] != 27 && raw[64] != 28) || s.SetByteSlice(raw[32:64]) || s.IsZero() || s.IsOverHalfOrder() {
		return "", ErrSignature
	}
	// The library expects the recovery byte before the two scalars.
	pub, _, err := ecdsa.RecoverCompact(append([]byte{raw[64]}, raw[:64]...), hash)
	if err != nil {
		return "", ErrSignature
	}
	addressHash := keccak(pub.SerializeUncompressed()[1:])
	return "0x" + addressHash[len(addressHash)-40:], nil
}

func (cfg Config) sender() string {
	if cfg.Sponsor != "" {
		return cfg.Sponsor
	}
	return cfg.Payer
}

// Hash internal ABI hex words into another word, omitting the 0x prefix.
func hashWords(parts ...string) string {
	bytes, _ := hex.DecodeString(strings.Join(parts, ""))
	return keccak(bytes)[2:]
}

func typeHash(s string) string { return keccak([]byte(s))[2:] }

func (cfg Config) domain(contract string) string {
	name, version := "BunkerAgentEscrow", "2"
	if contract == cfg.Token {
		name, version = "Bunker Token", "1"
	}
	return hashWords(typeHash(domainType), typeHash(name), typeHash(version), uintWord(31337), addressWord(contract))
}

func (cfg Config) digest(contract string, fields ...string) string {
	return "0x" + hashWords("1901", cfg.domain(contract), hashWords(fields...))
}

// BuildProposal lets an independent signer reconstruct the exact typed
// digests from the pinned contract addresses, method and contract nonces.
func BuildProposal(cfg Config, call Call, nonce, permitNonce, deadline uint64) (Proposal, error) {
	if !cfg.valid() || cfg.Sponsor == "" {
		return Proposal{}, ErrConfig
	}
	p, err := cfg.method(call)
	if err != nil {
		return Proposal{}, err
	}
	return cfg.proposal(p, nonce, permitNonce, deadline)
}

func (cfg Config) proposal(p payment, nonce, permitNonce, deadline uint64) (Proposal, error) {
	if deadline == 0 || !p.funding() && permitNonce != 0 {
		return Proposal{}, ErrCall
	}
	if p.callHash == "" {
		p.callHash = hashWords(p.input[2:])
	}
	q := Proposal{Nonce: nonce, PermitNonce: permitNonce, Deadline: deadline}
	q.Digest = cfg.digest(cfg.Escrow, typeHash(sponsoredType), addressWord(cfg.Payer),
		addressWord(cfg.Sponsor), uintWord(nonce), uintWord(deadline), p.callHash)
	if p.funding() {
		q.PermitDigest = cfg.digest(cfg.Token, typeHash(permitType), addressWord(cfg.Payer),
			addressWord(cfg.Escrow), amountWord(p.amount), uintWord(permitNonce), uintWord(deadline))
	}
	return q, nil
}

// VerifyProposal checks both signatures offline. It cannot determine
// whether a nonce has been used or the deadline has passed on chain.
func VerifyProposal(cfg Config, call Call) error {
	if !cfg.valid() || cfg.Sponsor == "" {
		return ErrConfig
	}
	_, err := cfg.encode(call)
	return err
}

// Recheck the original signatures even during recovery. Nonces and expiry
// are checked against the live chain only for a new submission.
func (cfg Config) encode(call Call) (payment, error) {
	p, err := cfg.method(call)
	if err != nil {
		return payment{}, err
	}
	a := call.Authorization
	if cfg.Sponsor == "" {
		if a != (Authorization{}) {
			return payment{}, ErrSignature
		}
		return p, nil
	}
	if a.Signature == "" || p.funding() != (a.PermitSignature != "") {
		return payment{}, ErrSignature
	}
	p.proposal, err = cfg.proposal(p, a.Nonce, a.PermitNonce, a.Deadline)
	if err != nil {
		return payment{}, err
	}
	payer, err := RecoverAddress(p.proposal.Digest, a.Signature)
	if err != nil || payer != cfg.Payer {
		return payment{}, ErrSignature
	}
	if p.funding() {
		owner, err := RecoverAddress(p.proposal.PermitDigest, a.PermitSignature)
		if err != nil || owner != cfg.Payer {
			return payment{}, ErrSignature
		}
	}
	p.callHash = hashWords(p.input[2:])
	p.input = cfg.sponsorInput(p.input, a)
	return p, nil
}

// Dynamic bytes are length-prefixed and right-padded to the next word.
func bytesTail(value string) string {
	raw := strings.TrimPrefix(value, "0x")
	return uintWord(uint64(len(raw)/2)) + raw + strings.Repeat("0", (64-len(raw)%64)%64)
}

func (cfg Config) sponsorInput(calldata string, a Authorization) string {
	method, sig, permit := bytesTail(calldata), bytesTail(a.Signature), bytesTail(a.PermitSignature)
	const start = 6 * 32
	sigOffset := start + uint64(len(method)/2)
	permitOffset := sigOffset + uint64(len(sig)/2)
	return input("sponsor(address,uint256,uint256,bytes,bytes,bytes)", addressWord(cfg.Payer),
		uintWord(a.Nonce), uintWord(a.Deadline), uintWord(start), uintWord(sigOffset), uintWord(permitOffset), method, sig, permit)
}
