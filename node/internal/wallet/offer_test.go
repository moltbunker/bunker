package wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/records"
)

func TestPriceOffer(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	journal := new(memoryLog)
	sim, err := OpenWithIssuer(t.Context(), journal, "profile", 1000000, 300, pub)
	if err != nil {
		t.Fatal(err)
	}
	at := sim.lastTime
	var enrolled event
	if err := json.Unmarshal(journal.events[0], &enrolled); err != nil {
		t.Fatal(err)
	}
	enrolled.Issuer = nil
	missing, err := json.Marshal(enrolled)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), &memoryLog{events: [][]byte{missing}}, "profile", 0, 0); !errors.Is(err, ErrJournal) {
		t.Fatal("missing provider key enabled unsigned offers")
	}
	sim.now = func() time.Time { return time.Unix(int64(at), 0) }
	original := PriceOffer{Domain: OfferDomain, Version: 1, Network: Network, Asset: Asset,
		Account: sim.account, Operation: strings.Repeat("a", 48), Order: strings.Repeat("b", 48), Slots: 3, Hours: 720,
		HourlyUnits: 300, Issued: at, Expires: at + 120, Cancellation: UnservedHours}
	quote := func(o PriceOffer) Command {
		t.Helper()
		body, err := records.Canonical(o)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := records.Seal(key, body)
		if err != nil {
			t.Fatal(err)
		}
		return Command{Action: Quote, ID: original.Operation, Order: original.Order, Hours: original.Hours, MaxUnits: 216000, Offer: base64.StdEncoding.EncodeToString(signed)}
	}
	refuse := func(c Command) {
		t.Helper()
		if _, err := sim.Execute(t.Context(), "cli", c); !errors.Is(err, ErrInvalid) || len(journal.events) != 1 {
			t.Fatal("invalid offer changed wallet", err)
		}
	}
	for _, change := range []func(*PriceOffer){
		func(o *PriceOffer) { o.Version++ }, func(o *PriceOffer) { o.Domain = "bunker/other" },
		func(o *PriceOffer) { o.Network = "other" }, func(o *PriceOffer) { o.Asset = "other" },
		func(o *PriceOffer) { o.Slots++ }, func(o *PriceOffer) { o.Account = "sim-other" },
		func(o *PriceOffer) { o.Order = "other" }, func(o *PriceOffer) { o.Operation = "other" },
		func(o *PriceOffer) { o.Hours++ }, func(o *PriceOffer) { o.HourlyUnits = math.MaxUint64 },
		func(o *PriceOffer) { o.Issued++ }, func(o *PriceOffer) { o.Issued--; o.Expires = at },
		func(o *PriceOffer) { o.Expires = at + 301 }, func(o *PriceOffer) { o.Cancellation = "none" },
		func(o *PriceOffer) { o.Renew = true },
	} {
		bad := original
		change(&bad)
		refuse(quote(bad))
	}
	cmd := quote(original)
	bad := cmd
	bad.MaxUnits--
	refuse(bad)
	bad.MaxUnits = math.MaxUint64
	refuse(bad)
	bad.MaxUnits, bad.Offer = 0, ""
	refuse(bad)
	unsigned := openWallet(t, new(memoryLog), 1000000)
	if _, err := unsigned.Execute(t.Context(), "cli", cmd); !errors.Is(err, ErrInvalid) {
		t.Fatal("issuer absent", err)
	}
	snap := execute(t, sim, cmd)
	if !CheckOfferSnapshot(snap) || !bytes.Equal(snap.OfferIssuer, pub) || snap.Payment.TotalUnits != 216000 ||
		snap.Payment.QuoteExpiresUnix != original.Expires || len(journal.events[1]) > 2048 {
		t.Fatal("wrong signed terms")
	}
	snap.OfferIssuer[0] ^= 1
	if CheckOfferSnapshot(snap) {
		t.Fatal("accepted another signer")
	}
	sim = openWallet(t, journal, 0)
	restored := execute(t, sim, cmd)
	if !bytes.Equal(restored.Payment.TermsSha256, snap.Payment.TermsSha256) || !CheckOfferSnapshot(restored) {
		t.Fatal("offer changed on restart")
	}
	bad = cmd
	bad.MaxUnits++
	if _, err := sim.Execute(t.Context(), "cli", bad); !errors.Is(err, ErrConflict) {
		t.Fatal("changed limit accepted")
	}
	execute(t, sim, paymentCommand(restored.Payment, Request))
	sim.now = func() time.Time { return time.Unix(int64(original.Expires), 0) }
	if _, err := sim.Execute(t.Context(), "cli", paymentCommand(restored.Payment, Submit)); !errors.Is(err, ErrPhase) {
		t.Fatal("expired offer", err)
	}
	if state := execute(t, sim, Command{Action: Get}); state.Payment.State != "expired" || state.ReservedUnits != 0 || state.AvailableUnits != 1000000 {
		t.Fatal("hold not released")
	}
}
