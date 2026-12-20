package wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/records"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func TestWalletIndependentPayer(t *testing.T) {
	issuer, providerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	payer, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	j := new(memoryLog)
	ctx := t.Context()
	if _, err := OpenWithPins(ctx, j, "profile", 1000000, 300, issuer, issuer, 1); err == nil || len(j.events) != 0 {
		t.Fatal("provider can authorize its own order")
	}
	if _, err := OpenWithPins(ctx, j, "profile", 1000000, 300, nil, payer, 0); err == nil || len(j.events) != 0 {
		t.Fatal("accepted missing generation")
	}
	s, err := OpenWithPins(ctx, j, "profile", 1000000, 300, issuer, payer, 1)
	if err != nil {
		t.Fatal(err)
	}
	now := s.lastTime
	s.now = func() time.Time { return time.Unix(int64(now), 0) }
	offer := PriceOffer{Domain: OfferDomain, Version: 1, Network: Network, Asset: Asset,
		Account: s.account, Operation: strings.Repeat("a", 48), Order: strings.Repeat("b", 48), Slots: 3, Hours: 720,
		HourlyUnits: 300, Issued: now, Expires: now + 120, Cancellation: UnservedHours}
	body, err := records.Canonical(offer)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := records.Seal(providerKey, body)
	if err != nil {
		t.Fatal(err)
	}
	quote := execute(t, s, Command{Action: Quote, ID: offer.Operation, Order: offer.Order, Hours: offer.Hours, MaxUnits: 220000, Offer: base64.StdEncoding.EncodeToString(signed)})
	if len(quote.Payment.Decision) != 0 || !CheckDecisionSnapshot(quote) {
		t.Fatal("unexpected quote decision")
	}
	r := execute(t, s, paymentCommand(quote.Payment, Request))
	if !CheckDecisionSnapshot(r) || !bytes.Equal(r.Payer, payer) {
		t.Fatal("bad decision")
	}
	d, err := records.DecodeUnsigned[PaymentDecision](r.Payment.Decision)
	if err != nil || d.Domain != DecisionDomain || d.Version != 1 || d.Operation != offer.Operation || d.Order != offer.Order || d.Hours != offer.Hours ||
		d.TotalUnits != 216000 || d.MaxUnits != 220000 || d.Slots != 3 || d.Renew || d.Cancellation != UnservedHours ||
		d.Network != Network || d.Asset != Asset || d.Profile != "profile" || d.Account != r.Account || d.Nonce != r.Payment.Nonce || d.Generation != 1 ||
		d.Expires != offer.Expires || len(d.Challenge) != 32 || !bytes.Equal(d.Payer, payer) || !bytes.Equal(d.OfferIssuer, issuer) || !bytes.Equal(d.TermsSHA256, r.Payment.TermsSha256) {
		t.Fatal("decision differs from the reserved terms", err)
	}
	for name, mutate := range map[string]func(*v1.WalletSnapshot){
		"absent":   func(r *v1.WalletSnapshot) { r.Payment.Decision = nil },
		"payer":    func(r *v1.WalletSnapshot) { r.Payer = issuer },
		"amount":   func(r *v1.WalletSnapshot) { r.Payment.TotalUnits++ },
		"cap":      func(r *v1.WalletSnapshot) { r.Payment.MaxUnits++ },
		"nonce":    func(r *v1.WalletSnapshot) { r.Payment.Nonce++ },
		"account":  func(r *v1.WalletSnapshot) { r.Account = "other" },
		"boot":     func(r *v1.WalletSnapshot) { r.Generation++ },
		"expiry":   func(r *v1.WalletSnapshot) { r.Payment.QuoteExpiresUnix++ },
		"terms":    func(r *v1.WalletSnapshot) { r.Payment.TermsSha256[0] ^= 1 },
		"trailing": func(r *v1.WalletSnapshot) { r.Payment.Decision = append(r.Payment.Decision, 0) },
	} {
		copy := proto.Clone(r).(*v1.WalletSnapshot)
		mutate(copy)
		if CheckDecisionSnapshot(copy) {
			t.Fatalf("accepted %s change", name)
		}
	}
	submit := paymentCommand(r.Payment, Submit)
	signature := ed25519.Sign(key, r.Payment.Decision)
	d.MaxUnits++
	changed, err := records.Canonical(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range [][]byte{nil, signature[:63], ed25519.Sign(providerKey, r.Payment.Decision), ed25519.Sign(key, changed)} {
		if _, err := s.ExecuteWithApproval(ctx, "cli", submit, sig); !errors.Is(err, ErrPayer) || len(j.events) != 3 {
			t.Fatalf("invalid decision: %v", err)
		}
	}
	if _, err := s.ExecuteWithApproval(ctx, "other", submit, signature); !errors.Is(err, ErrPayer) {
		t.Fatal("changed caller")
	}
	if _, err := s.ExecuteWithApproval(ctx, "cli", paymentCommand(r.Payment, Cancel), signature); !errors.Is(err, ErrPayer) {
		t.Fatal("signature on wrong action")
	}
	pending, err := s.ExecuteWithApproval(ctx, "cli", submit, signature)
	if err != nil || pending.PendingUnits != 216000 || len(pending.Payment.Decision) != 0 || pending.AvailableUnits != 784000 {
		t.Fatal("submission", err)
	}
	if _, err := s.ExecuteWithApproval(ctx, "cli", submit, signature); !errors.Is(err, ErrPayer) || len(j.events) != 4 {
		t.Fatal("consumed signature accepted")
	}
	for _, event := range j.events {
		if len(event) > 2048 {
			t.Fatal("journal record too large")
		}
		for _, sensitive := range [][]byte{signature, r.Payment.Decision, key} {
			if bytes.Contains(event, sensitive) || bytes.Contains(event, []byte(hex.EncodeToString(sensitive))) || bytes.Contains(event, []byte(base64.StdEncoding.EncodeToString(sensitive))) {
				t.Fatal("retained replayable data")
			}
		}
	}
	s, err = OpenWithPins(ctx, j, "profile", 0, 0, nil, nil, 2)
	if err != nil {
		t.Fatal("restart", err)
	}
	now = offer.Expires + 1
	s.now = func() time.Time { return time.Unix(int64(now), 0) }
	for _, action := range []Action{Settle, Reorg, Reconcile, Refund} {
		result := execute(t, s, paymentCommand(r.Payment, action))
		if !bytes.Equal(result.Payer, payer) || len(result.Payment.Decision) != 0 {
			t.Fatal("approval reissued")
		}
	}
	if after := execute(t, s, Command{Action: Get}); after.AvailableUnits != 1000000 || after.RefundedUnits != 216000 {
		t.Fatal("double charge")
	}
	var e event
	if err := json.Unmarshal(j.events[3], &e); err != nil || e.Approval == nil {
		t.Fatal("missing approval fingerprint")
	}
	e.Approval.DecisionSHA256[0] ^= 1
	j.events[3], _ = json.Marshal(e)
	if _, err := OpenWithPins(ctx, j, "profile", 0, 0, nil, nil, 3); !errors.Is(err, ErrJournal) {
		t.Fatal("altered approval fingerprint accepted")
	}
	e.Approval = nil
	j.events[3], _ = json.Marshal(e)
	if _, err := OpenWithPins(ctx, j, "profile", 0, 0, nil, nil, 3); !errors.Is(err, ErrJournal) {
		t.Fatal("missing approval fingerprint accepted")
	}
}

func TestWalletExpiredPayerAndOtherOrders(t *testing.T) {
	ctx := t.Context()
	payer, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	j := new(memoryLog)
	s, err := OpenWithPins(ctx, j, "profile", 600, 300, nil, payer, 1)
	if err != nil {
		t.Fatal(err)
	}
	now := s.lastTime
	s.now = func() time.Time { return time.Unix(int64(now), 0) }
	reserve := func(id string) *v1.SimulatedPayment {
		q := execute(t, s, Command{Action: Quote, ID: id, Order: id, Hours: 1})
		return execute(t, s, paymentCommand(q.Payment, Request)).Payment
	}
	one, two := reserve("first"), reserve("second")
	proof := ed25519.Sign(key, one.Decision)
	if _, err := s.ExecuteWithApproval(ctx, "cli", paymentCommand(one, Submit), proof); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExecuteWithApproval(ctx, "cli", paymentCommand(two, Submit), proof); !errors.Is(err, ErrPayer) {
		t.Fatal("funded a second operation")
	}
	now = two.QuoteExpiresUnix
	if _, err := s.ExecuteWithApproval(ctx, "cli", paymentCommand(two, Submit), ed25519.Sign(key, two.Decision)); !errors.Is(err, ErrPayer) {
		t.Fatal("accepted expired approval")
	}
	if r := execute(t, s, Command{Action: Get, ID: "second"}); r.Payment.State != "expired" || r.AvailableUnits != 300 || r.PendingUnits != 300 {
		t.Fatal("expired hold did not release")
	}
	plain := openWallet(t, new(memoryLog), 300)
	if _, err := plain.ExecuteWithApproval(ctx, "cli", paymentCommand(one, Submit), proof); !errors.Is(err, ErrPayer) {
		t.Fatal("unsigned profile ignored signature")
	}
}

func TestWalletMissingPayerOnRecovery(t *testing.T) {
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	j := new(memoryLog)
	if _, err := OpenWithPins(t.Context(), j, "profile", 300, 300, nil, public, 1); err != nil {
		t.Fatal(err)
	}
	var funding event
	if err := json.Unmarshal(j.events[0], &funding); err != nil {
		t.Fatal(err)
	}
	funding.Payer = nil
	j.events[0], _ = json.Marshal(funding)
	if _, err := OpenWithPins(t.Context(), j, "profile", 0, 0, nil, nil, 2); !errors.Is(err, ErrJournal) {
		t.Fatal("missing payer silently selected unsigned mode")
	}
}
