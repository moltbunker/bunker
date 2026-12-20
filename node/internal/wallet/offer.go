package wallet

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"

	"bunker.local/node/internal/records"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

// PriceOffer is a provider's one-use price for a single synthetic order.
// Existing network offers and worker leases continue to require zero charge.
// Time is Unix seconds. HourlyUnits covers all three slots together.
type PriceOffer struct {
	Domain       string `cbor:"1,keyasint"`
	Version      uint64 `cbor:"2,keyasint"`
	Network      string `cbor:"3,keyasint"`
	Asset        string `cbor:"4,keyasint"`
	Account      string `cbor:"5,keyasint"`
	Operation    string `cbor:"6,keyasint"`
	Order        string `cbor:"7,keyasint"`
	Slots        uint32 `cbor:"8,keyasint"`
	Hours        uint32 `cbor:"9,keyasint"`
	HourlyUnits  uint64 `cbor:"10,keyasint"`
	Issued       uint64 `cbor:"11,keyasint"`
	Expires      uint64 `cbor:"12,keyasint"`
	Cancellation string `cbor:"13,keyasint"`
	Renew        bool   `cbor:"14,keyasint"`
}

const (
	OfferDomain   = "bunker/sim-price"
	UnservedHours = "refund-unserved-whole-hours"
	MaxOfferBytes = 512
)

// VerifyPriceOffer checks the authenticated terms against a separately
// provisioned pin, the payer and the user's hard limit. An existing order
// remains inspectable after its offer has expired.
func VerifyPriceOffer(raw, issuer []byte, account string, hourly uint64, p *v1.SimulatedPayment) (PriceOffer, error) {
	var zero PriceOffer
	if len(raw) == 0 || len(raw) > MaxOfferBytes || !records.ValidIssuer(issuer) || p == nil ||
		!ValidFunding(MaxCredit, hourly) || p.Hours == 0 || p.Hours > MaxHours || p.MaxUnits > MaxCredit ||
		p.TotalUnits != uint64(p.Hours)*hourly || p.MaxUnits < p.TotalUnits {
		return zero, ErrInvalid
	}
	offer, err := records.OpenTyped[PriceOffer](raw, issuer)
	if err != nil || offer.Domain != OfferDomain || offer.Version != 1 || offer.Network != Network || offer.Asset != Asset ||
		offer.Account != account || offer.Operation != p.OperationId || offer.Order != p.Order ||
		offer.Slots != 3 || offer.Hours != p.Hours || offer.HourlyUnits != hourly ||
		offer.Issued == 0 || offer.Expires <= offer.Issued || offer.Expires-offer.Issued > quoteSeconds ||
		offer.Cancellation != UnservedHours || offer.Renew {
		return zero, ErrInvalid
	}
	return offer, nil
}

// Verify again during replay at the recorded decision time. A profile
// provisioned for a signed rate can never be downgraded by omitting it.
func (s *Simulation) bindOffer(e event, p *v1.SimulatedPayment) error {
	if len(s.issuer) == 0 {
		if e.Offer != "" || e.MaxUnits != 0 {
			return ErrInvalid
		}
		return nil
	}
	if len(e.Offer) > base64.StdEncoding.EncodedLen(MaxOfferBytes) {
		return ErrInvalid
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(e.Offer)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != e.Offer {
		return ErrInvalid
	}
	p.MaxUnits = e.MaxUnits
	o, err := VerifyPriceOffer(raw, s.issuer, s.account, s.hourly, p)
	if err != nil || e.At < o.Issued || e.At >= o.Expires {
		return ErrInvalid
	}
	p.SignedOffer = raw
	p.QuoteExpiresUnix = o.Expires
	// Include the cap and exact signed bytes in the separate payer decision.
	digest := sha256.New()
	digest.Write([]byte("bunker/sim-accept/v1\x00"))
	digest.Write(p.TermsSha256)
	digest.Write(s.issuer)
	digest.Write(binary.BigEndian.AppendUint64(nil, e.MaxUnits))
	digest.Write(raw)
	p.TermsSha256 = digest.Sum(nil)
	return nil
}

// Check the reply against its own public evidence. Caller/request binding
// and the profile pin are checked separately at the control boundary.
func CheckOfferSnapshot(r *v1.WalletSnapshot) bool {
	p := r.Payment
	if len(r.OfferIssuer) == 0 {
		return p == nil || len(p.SignedOffer) == 0 && p.MaxUnits == 0
	}
	if p == nil {
		return records.ValidIssuer(r.OfferIssuer)
	}
	o, err := VerifyPriceOffer(p.SignedOffer, r.OfferIssuer, r.Account, r.HourlyUnits, p)
	return err == nil && p.QuoteExpiresUnix == o.Expires && r.ObservedUnix >= o.Issued
}

func (s *Simulation) restoreIssuer(issuer []byte) error {
	if len(issuer) > 0 && !records.ValidIssuer(issuer) {
		return ErrJournal
	}
	s.issuer = bytes.Clone(issuer)
	return nil
}
