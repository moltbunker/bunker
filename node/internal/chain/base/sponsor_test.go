package base

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

func ephemeralSigner(t *testing.T) (string, func(string) string) {
	t.Helper()
	key, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Zero)
	address := "0x" + keccak(key.PubKey().SerializeUncompressed()[1:])[26:]
	return address, func(digest string) string {
		t.Helper()
		raw, err := hex.DecodeString(strings.TrimPrefix(digest, "0x"))
		if err != nil || len(raw) != 32 {
			t.Fatal("expected 32-byte digest")
		}
		sig := ecdsa.SignCompact(key, raw, false)
		return "0x" + hex.EncodeToString(append(sig[1:], sig[0]))
	}
}

// The payer exists only in this test. Only the sponsor is unlocked at
// the mock node. The transaction, escrow and permit nonces are 0, 7, 3.
func sponsorFixture(t *testing.T) (*Client, *node, Call) {
	t.Helper()
	cfg := fixtureConfig()
	payer, sign := ephemeralSigner(t)
	cfg.Payer, cfg.Sponsor = payer, hexID("7", 20)
	c, n := fixtureWithConfig(t, cfg)
	n.values["eth_getBalance"] = "0x21e19e0c9bab2400000"
	n.values["eth_gasPrice"] = "0x3b9aca00"
	for _, addr := range []string{cfg.Token, cfg.Escrow} {
		n.values[addr+input("DOMAIN_SEPARATOR()")] = "0x" + cfg.domain(addr)
	}
	n.values[input("sponsorshipNonces(address)", addressWord(payer))] = "0x" + uintWord(7)
	n.values[input("nonces(address)", addressWord(payer))] = "0x" + uintWord(3)
	n.values[input("allowance(address,address)", addressWord(payer), addressWord(cfg.Escrow))] = "0x" + uintWord(0)
	call := reserve()
	q, err := c.Proposal(t.Context(), call, 255)
	if err != nil || q.Nonce != 7 || q.PermitNonce != 3 || q.Deadline != 255 || q.Digest == q.PermitDigest {
		t.Fatal(q, err)
	}
	offline, err := BuildProposal(cfg, call, 7, 3, 255)
	if err != nil || offline != q {
		t.Fatal("signer and daemon proposals differ", err)
	}
	call.Authorization = Authorization{Nonce: 7, PermitNonce: 3, Deadline: 255, Signature: sign(q.Digest), PermitSignature: sign(q.PermitDigest)}

	n.receipt.From = cfg.Sponsor
	approval := n.receipt.Logs[0]
	approval.Topics = []string{keccak([]byte("Approval(address,address,uint256)")), "0x" + addressWord(payer), "0x" + addressWord(cfg.Escrow)}
	relayed := approval
	relayed.Address = cfg.Escrow
	relayed.Topics = []string{keccak([]byte("SponsoredCall(address,address,uint256,bytes32)")), "0x" + addressWord(payer), "0x" + addressWord(cfg.Sponsor), "0x" + uintWord(7)}
	unsigned, err := cfg.method(call)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := hex.DecodeString(unsigned.input[2:])
	relayed.Data = keccak(data)
	n.receipt.Logs = append([]event{approval, n.receipt.Logs[0], n.receipt.Logs[1]}, relayed)
	for i := range n.receipt.Logs {
		n.receipt.Logs[i].LogIndex = quantity(uint64(i))
	}
	return c, n, call
}

func TestSponsoredPaymentRecovery(t *testing.T) {
	c, n, call := sponsorFixture(t)
	ctx := t.Context()
	if err := VerifyProposal(c.cfg, call); err != nil {
		t.Fatal(err)
	}
	if nonce, err := c.Nonce(ctx); nonce != 0 || err != nil {
		t.Fatal(nonce, err)
	}
	n.loseReply = true
	if _, err := c.Send(ctx, call, 0); !errors.Is(err, ErrPending) {
		t.Fatal(err)
	}
	if n.simulated["from"] != c.cfg.Sponsor || n.simulated["maxFeePerGas"] != n.values["eth_gasPrice"] {
		t.Fatal("unfunded simulation")
	}
	calldata := n.simulated["data"].(string)
	raw, err := words("0x"+calldata[10:], 24)
	if err != nil || calldata[:10] != input("sponsor(address,uint256,uint256,bytes,bytes,bytes)") ||
		raw[0] != addressWord(c.cfg.Payer) || raw[1] != uintWord(7) || raw[2] != uintWord(255) ||
		raw[3] != uintWord(192) || raw[4] != uintWord(512) || raw[5] != uintWord(640) ||
		raw[6] != uintWord(260) || raw[16] != uintWord(65) || raw[20] != uintWord(65) {
		t.Fatal("wrong sponsored ABI envelope")
	}
	// The chain has advanced. The signatures are now expired, the nonces
	// have advanced, and the sponsor has spent its last native gas.
	n.newest = &block{Number: "0x3", Timestamp: "0x100", Hash: hexID("9", 32)}
	n.values["eth_getBalance"] = "0x0"
	n.values[input("sponsorshipNonces(address)", addressWord(c.cfg.Payer))] = "0x" + uintWord(8)
	n.values[input("nonces(address)", addressWord(c.cfg.Payer))] = "0x" + uintWord(4)
	restarted := n.client(t)
	r, err := restarted.Recover(ctx, call, 0)
	if err != nil || r.Hash != n.receipt.TransactionHash {
		t.Fatal(r, err)
	}
	if err := restarted.Verify(ctx, call, 0, r); err != nil {
		t.Fatal(err)
	}
	if got, err := restarted.Send(ctx, call, 0); err != nil || got != r || n.submitted != 1 {
		t.Fatal("replayed sponsored payment", err)
	}
}

func TestSponsoredSignatureBinding(t *testing.T) {
	c, n, call := sponsorFixture(t)
	ctx := t.Context()
	for i, change := range []func(*Config, *Call){
		func(cfg *Config, _ *Call) { cfg.Sponsor = hexID("9", 20) },
		func(cfg *Config, _ *Call) { cfg.Sponsor = "" },
		func(cfg *Config, _ *Call) { cfg.Token = hexID("9", 20) },
		func(cfg *Config, _ *Call) { cfg.Escrow = hexID("9", 20) },
		func(cfg *Config, _ *Call) { cfg.Providers[0] = hexID("9", 20) },
		func(_ *Config, q *Call) { q.Release = hexID("9", 32) },
		func(_ *Config, q *Call) { q.Authorization.Nonce++ },
		func(_ *Config, q *Call) { q.Authorization.PermitNonce++ },
		func(_ *Config, q *Call) { q.Authorization.Deadline++ },
		func(_ *Config, q *Call) { q.Authorization.Signature = q.Authorization.PermitSignature },
		func(_ *Config, q *Call) { q.Authorization.Signature = "" },
		func(_ *Config, q *Call) { q.Authorization.PermitSignature = "" },
	} {
		cfg, changed := c.cfg, call
		change(&cfg, &changed)
		if err := VerifyProposal(cfg, changed); err == nil {
			t.Fatalf("accepted modified authorization %d", i)
		}
		if _, err := cfg.encode(changed); err == nil {
			t.Fatalf("encoded modified authorization %d", i)
		}
	}
	if _, err := c.Send(ctx, reserve(), 0); !errors.Is(err, ErrSignature) || n.submitted != 0 {
		t.Fatal("unsigned fallback", err)
	}
	if _, err := c.Proposal(ctx, Call{Action: "approve", Amount: "1"}, 255); !errors.Is(err, ErrCall) {
		t.Fatal("standalone approval", err)
	}
}

func TestSponsoredPreflightFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		change func(*node)
	}{
		{"wrong chain", ErrChain, func(n *node) { n.values["eth_chainId"] = "0x2105" }},
		{"wrong token domain", ErrChain, func(n *node) { n.values[n.cfg.Token+input("DOMAIN_SEPARATOR()")] = hexID("a", 32) }},
		{"wrong escrow domain", ErrChain, func(n *node) { n.values[n.cfg.Escrow+input("DOMAIN_SEPARATOR()")] = hexID("a", 32) }},
		{"expired", ErrCall, func(n *node) { n.head.Timestamp = "0x100" }},
		{"spent sponsor nonce", ErrSignature, func(n *node) {
			n.values[input("sponsorshipNonces(address)", addressWord(n.cfg.Payer))] = "0x" + uintWord(8)
		}},
		{"spent permit nonce", ErrSignature, func(n *node) { n.values[input("nonces(address)", addressWord(n.cfg.Payer))] = "0x" + uintWord(4) }},
		{"no sponsor balance", ErrSponsorGas, func(n *node) { n.values["eth_getBalance"] = "0x0" }},
		{"insufficient sponsor gas", ErrSponsorGas, func(n *node) { n.values["eth_getBalance"] = "0x10" }},
		{"existing allowance", ErrCall, func(n *node) {
			n.values[input("allowance(address,address)", addressWord(n.cfg.Payer), addressWord(n.cfg.Escrow))] = "0x" + uintWord(1)
		}},
		{"simulation failed", ErrCall, func(n *node) { n.values["simulate"] = "0x00" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, n, call := sponsorFixture(t)
			tc.change(n)
			if _, err := c.Send(t.Context(), call, 0); !errors.Is(err, tc.err) || n.submitted != 0 {
				t.Fatal(err, n.submitted)
			}
		})
	}
}

func TestSponsoredEventVerification(t *testing.T) {
	for i, change := range []func(*node){
		func(n *node) { n.receipt.From = n.cfg.Payer },
		func(n *node) { n.receipt.Logs[0].Data = "0x" + uintWord(1) },
		func(n *node) { n.receipt.Logs[0].Topics[2] = "0x" + addressWord(n.cfg.Sponsor) },
		func(n *node) { n.receipt.Logs[3].Data = hexID("a", 32) },
		func(n *node) { n.receipt.Logs[3].Topics[1] = "0x" + addressWord(n.cfg.Sponsor) },
		func(n *node) { n.receipt.Logs[3].Topics[3] = "0x" + uintWord(0) },
		func(n *node) { n.receipt.Logs = n.receipt.Logs[:3] },
	} {
		c, n, call := sponsorFixture(t)
		r, err := c.Send(t.Context(), call, 0)
		if err != nil {
			t.Fatal(err)
		}
		change(n)
		if err := c.Verify(t.Context(), call, 0, r); !errors.Is(err, ErrReceipt) {
			t.Fatalf("accepted incorrect sponsored event %d", i)
		}
	}
}

func TestNonFundingProposalAndAddressRecovery(t *testing.T) {
	cfg := fixtureConfig()
	payer, sign := ephemeralSigner(t)
	cfg.Payer, cfg.Sponsor = payer, hexID("7", 20)
	for _, action := range []string{"activate", "refund"} {
		call := Call{Action: action, ID: reserve().ID}
		q, err := BuildProposal(cfg, call, 1, 0, 255)
		if err != nil || q.PermitDigest != "" {
			t.Fatal(q, err)
		}
		call.Authorization = Authorization{Nonce: 1, Deadline: 255, Signature: sign(q.Digest)}
		if err := VerifyProposal(cfg, call); err != nil {
			t.Fatal(err)
		}
		call.Authorization.PermitSignature = call.Authorization.Signature
		if err := VerifyProposal(cfg, call); !errors.Is(err, ErrSignature) {
			t.Fatal(err)
		}
	}
	digest := keccak([]byte("\x19Ethereum Signed Message:\n4test"))
	signature := sign(digest)
	if got, err := RecoverAddress(digest, signature); err != nil || got != payer {
		t.Fatal(got, err)
	}
	for _, invalid := range []string{
		signature[:130] + "00", signature[:130] + "1d", strings.ToUpper(signature),
		signature[:66] + strings.Repeat("f", 64) + signature[130:], signature[:66] + strings.Repeat("0", 64) + signature[130:],
	} {
		if _, err := RecoverAddress(digest, invalid); !errors.Is(err, ErrSignature) {
			t.Fatal("accepted malformed signature")
		}
	}
}
