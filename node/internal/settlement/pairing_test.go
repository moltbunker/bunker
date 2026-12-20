package settlement

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/chain/base"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

type testPayer struct {
	address string
	sign    func(string) string
}

func temporaryPayer(t *testing.T) testPayer {
	t.Helper()
	key, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Zero)
	h := sha3.NewLegacyKeccak256()
	h.Write(key.PubKey().SerializeUncompressed()[1:])
	return testPayer{address: "0x" + hex.EncodeToString(h.Sum(nil)[12:]), sign: func(digest string) string {
		t.Helper()
		raw, err := hex.DecodeString(strings.TrimPrefix(digest, "0x"))
		if err != nil || len(raw) != 32 {
			t.Fatal("missing or malformed digest")
		}
		sig := ecdsa.SignCompact(key, raw, false)
		return "0x" + hex.EncodeToString(append(sig[1:], sig[0]))
	}}
}

func (payer testPayer) authorization(terms Result) Request {
	q := Request{Action: "authorize", Signature: payer.sign(terms.Digest)}
	if terms.PermitDigest != "" {
		q.PermitSignature = payer.sign(terms.PermitDigest)
	}
	return q
}

// The sponsorship nonce counts every settled action. ERC-2612 nonces
// advance only for a charge, independent of activation and refunds.
type sponsoredLedger struct {
	*paymentChain
	permits uint64
}

func (c *sponsoredLedger) Proposal(_ context.Context, call base.Call, deadline uint64) (base.Proposal, error) {
	var permit uint64
	if call.Action == "reserve" || call.Action == "extend" {
		permit = c.permits
	}
	return base.BuildProposal(c.cfg, call, uint64(len(c.mined)), permit, deadline)
}

func (c *sponsoredLedger) Send(ctx context.Context, call base.Call, nonce uint64) (base.Receipt, error) {
	if call.Authorization.Nonce != uint64(len(c.mined)) || base.VerifyProposal(c.cfg, call) != nil {
		return base.Receipt{}, base.ErrSignature
	}
	paid := call.Action == "reserve" || call.Action == "extend"
	if paid {
		if call.Authorization.PermitNonce != c.permits {
			return base.Receipt{}, base.ErrSignature
		}
		// The token permit and escrow transfer occur in the same transaction.
		c.allowance = call.Amount
		defer func() { c.allowance = "0" }()
	}
	before := len(c.mined)
	r, err := c.paymentChain.Send(ctx, call, nonce)
	if paid && len(c.mined) > before {
		c.permits++
	}
	return r, err
}

func (c *sponsoredLedger) restart() *Wallet {
	w := c.reopen()
	w.chain = c
	return w
}

func pairingFixture(t *testing.T) (*Wallet, *sponsoredLedger, testPayer) {
	t.Helper()
	_, chain := paymentFixture(t)
	payer := temporaryPayer(t)
	chain.cfg.Payer = payer.address
	chain.cfg.Sponsor = "0x" + strings.Repeat("7", 40)
	c := &sponsoredLedger{paymentChain: chain}
	w := c.restart()
	if err := w.save(&journal{Config: chain.cfg, Orders: map[string]entry{}}); err != nil {
		t.Fatal(err)
	}
	return w, c, payer
}

func runWallet(t *testing.T, w *Wallet, q Request) Result {
	t.Helper()
	r, err := w.Execute(t.Context(), q)
	if err != nil {
		t.Fatalf("%s %s: %v", q.Action, q.Purpose, err)
	}
	return r
}

func refusePairing(t *testing.T, w *Wallet, q Request) {
	t.Helper()
	if _, err := w.Execute(t.Context(), q); !errors.Is(err, ErrPairing) {
		t.Fatalf("%s %s should require fresh proof, got %v", q.Action, q.Purpose, err)
	}
}

func pairWallet(t *testing.T, w *Wallet, payer testPayer) {
	t.Helper()
	challenge := runWallet(t, w, Request{Action: "challenge"})
	proof := Request{Action: "pair", Signature: payer.sign(challenge.Digest)}
	r := runWallet(t, w, proof)
	if !r.Paired || r.Sponsor != w.cfg.Sponsor || r.Decision != "" || r.Digest != "" {
		t.Fatal("incorrect pairing response")
	}
}

func preparePayment(action string) Request {
	q := request(action)
	q.Action, q.Purpose = "prepare", action
	return q
}

func TestPairingChallengeScopeAndReplay(t *testing.T) {
	w, c, payer := pairingFixture(t)
	challenge := runWallet(t, w, Request{Action: "challenge"})
	scope := sha256.Sum256([]byte("bunker/local-wallet/v1\x00" + w.path))
	cfg := w.cfg
	prefix := fmt.Sprintf("Bunker-local-pair-v1:31337:%s:%s:%s:%s:%s:0x%x:0x", payer.address, cfg.Genesis, cfg.Token, cfg.Escrow, cfg.Sponsor, scope)
	h := sha3.NewLegacyKeccak256()
	fmt.Fprintf(h, "\x19Ethereum Signed Message:\n%d", len(challenge.Decision))
	h.Write([]byte(challenge.Decision))
	if challenge.Paired || !strings.HasPrefix(challenge.Decision, prefix) || challenge.Digest != "0x"+hex.EncodeToString(h.Sum(nil)) {
		t.Fatal("pairing challenge omitted its scope or personal message prefix")
	}
	proof := Request{Action: "pair", Signature: payer.sign(challenge.Digest)}
	refusePairing(t, c.restart(), proof)
	newer := runWallet(t, w, Request{Action: "challenge"})
	if newer.Digest == challenge.Digest {
		t.Fatal("repeated challenge")
	}
	refusePairing(t, w, proof)
	// Even a refused proof consumes the challenge it was presented against.
	refusePairing(t, w, Request{Action: "pair", Signature: payer.sign(newer.Digest)})
	current := runWallet(t, w, Request{Action: "challenge"})
	proof.Signature = payer.sign(current.Digest)
	if !runWallet(t, w, proof).Paired {
		t.Fatal("valid proof refused")
	}
	refusePairing(t, w, proof)
	if runWallet(t, c.restart(), Request{Action: "balance"}).Paired || c.sends != 0 {
		t.Fatal("pairing survived restart or submitted a transaction")
	}
}

func TestRefuseInvalidPairingProof(t *testing.T) {
	w, c, payer := pairingFixture(t)
	other := temporaryPayer(t)
	for _, kind := range []string{"wrong signer", "expired", "permit attached", "malformed"} {
		challenge := runWallet(t, w, Request{Action: "challenge"})
		proof := Request{Action: "pair", Signature: payer.sign(challenge.Digest)}
		bad := proof
		switch kind {
		case "wrong signer":
			bad.Signature = other.sign(challenge.Digest)
		case "expired":
			w.session.expires = time.Now().Add(-time.Second)
		case "permit attached":
			bad.PermitSignature = bad.Signature
		case "malformed":
			bad.Signature = "0x00"
		}
		refusePairing(t, w, bad)
		refusePairing(t, w, proof)
		refusePairing(t, w, preparePayment("fund"))
		if w.paired() || c.sends != 0 {
			t.Fatalf("accepted %s", kind)
		}
	}
	direct, _ := paymentFixture(t)
	for _, action := range []string{"challenge", "pair", "disconnect", "authorize", "prepare"} {
		refusePairing(t, direct, Request{Action: action})
	}
}

func TestSponsoredDecisionLifeCycle(t *testing.T) {
	w, c, payer := pairingFixture(t)
	pairWallet(t, w, payer)
	var firstPermit string
	for i, action := range []string{"fund", "activate", "extend", "refund"} {
		q := request(action)
		if action == "extend" {
			// The same price as the first reservation, but a new permit nonce.
			q.Hours, q.MaxWei = 4, units(2)
		}
		refusePairing(t, w, q)
		prepare := q
		prepare.Action, prepare.Purpose = "prepare", action
		terms := runWallet(t, w, prepare)
		paid := action == "fund" || action == "extend"
		if !terms.Paired || terms.Digest == "" || (terms.PermitDigest != "") != paid || terms.TxHash != "" || len(strings.Split(terms.Decision, ":")) != 19 {
			t.Fatalf("incomplete %s decision", action)
		}
		approval := payer.authorization(terms)
		invalid := approval
		if paid {
			invalid.PermitSignature = ""
			refusePairing(t, w, invalid)
			if action == "fund" {
				firstPermit = approval.PermitSignature
			} else {
				invalid.PermitSignature = firstPermit
				refusePairing(t, w, invalid)
			}
		} else {
			invalid.PermitSignature = firstPermit
			refusePairing(t, w, invalid)
		}
		refusePairing(t, w, q)
		queued := runWallet(t, w, approval)
		if !queued.Paired || queued.TxHash != "" || c.sends != i || readJournal(t, w).Pending != nil {
			t.Fatal("approval submitted a payment")
		}
		refusePairing(t, w, approval)
		result := runWallet(t, w, q)
		if c.sends != i+1 || len(c.mined) != i+1 || c.allowance != "0" || !w.paired() || w.session.call != (base.Call{}) {
			t.Fatal("decision was not consumed once")
		}
		if action == "refund" && result.Summary.Refunded != units(4) {
			t.Fatal("unexpected refund")
		}
		refusePairing(t, w, approval)
		runWallet(t, w, q)
		if c.sends != i+1 {
			t.Fatal("duplicate operation resubmitted")
		}
	}
	if c.permits != 2 {
		t.Fatal("wrong number of permit signatures")
	}
}

func TestQueuedApprovalInvalidation(t *testing.T) {
	for _, cause := range []string{"disconnect", "restart", "new challenge", "expired pairing", "expired decision", "replacement", "failed replacement"} {
		t.Run(cause, func(t *testing.T) {
			w, c, payer := pairingFixture(t)
			pairWallet(t, w, payer)
			prepare := preparePayment("fund")
			approval := payer.authorization(runWallet(t, w, prepare))
			runWallet(t, w, approval)
			switch cause {
			case "disconnect":
				if runWallet(t, w, Request{Action: "disconnect"}).Paired {
					t.Fatal("still connected")
				}
			case "restart":
				w = c.restart()
			case "new challenge":
				runWallet(t, w, Request{Action: "challenge"})
			case "expired pairing":
				w.session.pairedUntil = time.Now().Add(-time.Second)
			case "expired decision":
				w.session.expires = time.Now().Add(-time.Second)
			case "replacement":
				prepare.Agent[0]++
				runWallet(t, w, prepare)
			case "failed replacement":
				prepare.MaxWei = "1"
				if _, err := w.Execute(t.Context(), prepare); !errors.Is(err, ErrLimit) {
					t.Fatal(err)
				}
			}
			refusePairing(t, w, approval)
			refusePairing(t, w, request("fund"))
			if c.sends != 0 || readJournal(t, w).Pending != nil {
				t.Fatal("stale authorization produced a payment")
			}
		})
	}
}

func TestAuthorizationRequiresExactDecision(t *testing.T) {
	w, c, payer := pairingFixture(t)
	pairWallet(t, w, payer)
	terms := runWallet(t, w, preparePayment("fund"))
	approval := payer.authorization(terms)
	other := temporaryPayer(t)
	for _, bad := range []Request{
		{Action: "authorize", Signature: other.sign(terms.Digest), PermitSignature: approval.PermitSignature},
		{Action: "authorize", Signature: approval.Signature, PermitSignature: other.sign(terms.PermitDigest)},
		{Action: "authorize", Signature: approval.PermitSignature, PermitSignature: approval.Signature},
	} {
		refusePairing(t, w, bad)
		refusePairing(t, w, request("fund"))
	}
	w.session.expires = time.Now().Add(-time.Second)
	refusePairing(t, w, approval)
	terms = runWallet(t, w, preparePayment("fund"))
	runWallet(t, w, payer.authorization(terms))
	for _, change := range []func(*Request){
		func(q *Request) { q.Release[0]++ },
		func(q *Request) { q.Agent[0]++ },
		func(q *Request) { q.Hours++; q.MaxWei = units(3) },
	} {
		modified := request("fund")
		change(&modified)
		refusePairing(t, w, modified)
	}
	if c.sends != 0 {
		t.Fatal("modified request accepted")
	}
}

func TestSponsoredRecoveryRequiresFreshConsentOnlyForUnminedCalls(t *testing.T) {
	w, c, payer := pairingFixture(t)
	pairWallet(t, w, payer)
	terms := runWallet(t, w, preparePayment("fund"))
	old := payer.authorization(terms)
	runWallet(t, w, old)
	c.interrupt = "reserve"
	if _, err := w.Execute(t.Context(), request("fund")); !errors.Is(err, base.ErrPending) {
		t.Fatal(err)
	}
	intent := readJournal(t, w).Pending
	if intent == nil || len(c.mined) != 0 {
		t.Fatal("missing intent after interrupted submission")
	}

	// Advance the local chain beyond the old signature deadline.
	w = c.restart()
	c.orders[intent.Call.ID] = base.Summary{ObservedAt: intent.Call.Authorization.Deadline + 1}
	refusePairing(t, w, request("fund"))
	pairWallet(t, w, payer)
	replacement := runWallet(t, w, preparePayment("fund"))
	if replacement.Digest == terms.Digest || replacement.PermitDigest == terms.PermitDigest {
		t.Fatal("renewed proposal reused an expired digest")
	}
	refusePairing(t, w, old)
	runWallet(t, w, payer.authorization(replacement))
	runWallet(t, w, request("fund"))
	if len(c.mined) != 1 || c.mined[0].Nonce != intent.Nonce || c.permits != 1 {
		t.Fatal("retry changed the nonce or duplicated a charge")
	}

	// A mined activation can be observed without pairing or re-signing.
	runWallet(t, w, payer.authorization(runWallet(t, w, preparePayment("activate"))))
	c.lose = "activate"
	if _, err := w.Execute(t.Context(), request("activate")); !errors.Is(err, base.ErrPending) {
		t.Fatal(err)
	}
	sends := c.sends
	w = c.restart()
	status := runWallet(t, w, request("status"))
	if status.Paired || status.Summary.Status != 2 || c.sends != sends || readJournal(t, w).Pending != nil {
		t.Fatal("status failed to reconcile an already mined payment")
	}
	refusePairing(t, w, request("extend"))
}

type unavailableAllowance struct{ *sponsoredLedger }

func (unavailableAllowance) Allowance(context.Context) (string, error) {
	return "", base.ErrRPC
}

func TestFailedSessionReplyGrantsNoAuthority(t *testing.T) {
	for _, action := range []string{"challenge", "pair", "prepare", "authorize", "disconnect"} {
		t.Run(action, func(t *testing.T) {
			w, c, payer := pairingFixture(t)
			q := Request{Action: action}
			switch action {
			case "challenge", "disconnect":
				pairWallet(t, w, payer)
			case "pair":
				q.Signature = payer.sign(runWallet(t, w, Request{Action: "challenge"}).Digest)
			case "prepare":
				pairWallet(t, w, payer)
				q = preparePayment("fund")
			case "authorize":
				pairWallet(t, w, payer)
				q = payer.authorization(runWallet(t, w, preparePayment("fund")))
			}
			// Fail the last read after validating the submitted decision.
			w.chain = unavailableAllowance{c}
			if _, err := w.Execute(t.Context(), q); !errors.Is(err, base.ErrRPC) {
				t.Fatal(err)
			}
			w.chain = c
			if w.session.challenge != "" || w.session.text != "" || w.session.call != (base.Call{}) ||
				w.paired() != (action == "prepare") || c.sends != 0 {
				t.Fatal("failed acknowledgement left a new grant")
			}
			refusePairing(t, w, request("fund"))
		})
	}
}
