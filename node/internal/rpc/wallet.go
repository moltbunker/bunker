package rpc

import (
	"crypto/ed25519"
	"encoding/hex"
	"regexp"

	simchain "bunker.local/node/internal/chain/fixture"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wallet"
)

var (
	simulatedHash     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	walletLabel       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)
	simulationAccount = regexp.MustCompile(`^sim-[0-9a-f]{32}$`)
)

func checkWalletRequest(req ControlRequest) error {
	if !validControlProof(req.GetHeader()) {
		return ErrControl
	}
	switch q := req.(type) {
	case *v1.WalletQuery:
		if q.OperationId == "" || walletLabel.MatchString(q.OperationId) {
			return nil
		}
	case *v1.WalletQuoteRequest:
		if walletLabel.MatchString(q.OperationId) && walletLabel.MatchString(q.Order) && q.Hours > 0 && q.Hours <= wallet.MaxHours &&
			len(q.SignedOffer) <= wallet.MaxOfferBytes && (len(q.SignedOffer) == 0) == (q.MaxUnits == 0) && q.MaxUnits <= wallet.MaxCredit {
			return nil
		}
	case *v1.WalletAction:
		if walletLabel.MatchString(q.OperationId) && validCommitment(q.TermsSha256) && (len(q.PayerSignature) == 0 || len(q.PayerSignature) == ed25519.SignatureSize) {
			return nil
		}
	case *v1.WalletRefundRequest:
		if walletLabel.MatchString(q.OperationId) && validCommitment(q.TermsSha256) && q.ServedHours <= wallet.MaxHours {
			return nil
		}
	}
	return ErrControl
}

func CheckWalletSnapshot(r *v1.WalletSnapshot) error {
	if r == nil || r.Generation == 0 || r.Revision == 0 || r.ObservedUnix == 0 || r.ObservedUnix > 253402300799 ||
		len(r.RequestId) > 128 || !identifier.MatchString(r.RequestId) || len(r.Profile) > 64 || !identifier.MatchString(r.Profile) ||
		r.Network != wallet.Network || r.Asset != wallet.Asset || !simulationAccount.MatchString(r.Account) || !wallet.ValidFunding(r.InitialUnits, r.HourlyUnits) ||
		!wallet.CheckOfferSnapshot(r) || !wallet.CheckDecisionSnapshot(r) {
		return ErrControl
	}
	if !simulatedHash.MatchString(r.HeadHash) || r.HeadNumber > 256 || (r.HeadNumber == 0) != (r.HeadHash == simchain.Genesis().Hash) ||
		(r.DisputedOperationId == "") != (r.DisputedUnits == 0) || r.DisputedUnits > 0 && !walletLabel.MatchString(r.DisputedOperationId) {
		return ErrControl
	}
	left := r.InitialUnits
	for _, value := range []uint64{r.AvailableUnits, r.ReservedUnits, r.PendingUnits, r.DisputedUnits, r.EscrowUnits, r.ProviderUnits, r.BurnedUnits, r.TreasuryUnits} {
		if value > left {
			return ErrControl
		}
		left -= value
	}
	if left != 0 || r.BurnedUnits != r.TreasuryUnits*4 || r.ProviderUnits != r.TreasuryUnits*95 || r.RefundedUnits > 256*wallet.MaxCredit {
		return ErrControl
	}
	p := r.Payment
	if p == nil {
		if r.Revision != 1 || r.HeadNumber != 0 || r.AvailableUnits != r.InitialUnits || r.RefundedUnits != 0 {
			return ErrControl
		}
		return nil
	}
	if p.Nonce < 2 || p.Nonce > r.Revision || !walletLabel.MatchString(p.OperationId) || !walletLabel.MatchString(p.Order) ||
		p.Hours == 0 || p.Hours > wallet.MaxHours || p.TotalUnits != uint64(p.Hours)*r.HourlyUnits || !validCommitment(p.TermsSha256) ||
		p.QuoteExpiresUnix == 0 || p.QuoteExpiresUnix > 253402300799 || p.ServedHours > p.Hours {
		return ErrControl
	}
	if p.State != "closed" && (p.ServedHours != 0 || p.BurnedUnits != 0 || p.ProviderUnits != 0 || p.TreasuryUnits != 0 || p.RefundedUnits != 0) {
		return ErrControl
	}
	if p.OrphanedBlockHash != "" && (!simulatedHash.MatchString(p.OrphanedBlockHash) || p.BlockHash == p.OrphanedBlockHash || p.OrphanedBlockHash == r.HeadHash) {
		return ErrControl
	}
	if p.State == "confirmed" || p.State == "closed" {
		if p.BlockNumber == 0 || p.BlockNumber > r.HeadNumber || !simulatedHash.MatchString(p.BlockHash) || (p.BlockNumber == r.HeadNumber) != (p.BlockHash == r.HeadHash) {
			return ErrControl
		}
	} else if p.BlockNumber != 0 || p.BlockHash != "" || p.State != "disputed" && p.OrphanedBlockHash != "" {
		return ErrControl
	}
	if (p.State == "disputed") != (p.OperationId == r.DisputedOperationId) {
		return ErrControl
	}
	switch p.State {
	case "quoted", "reserved":
		if p.QuoteExpiresUnix <= r.ObservedUnix || p.Transaction != "" || p.State == "reserved" && r.ReservedUnits < p.TotalUnits {
			return ErrControl
		}
	case "cancelled", "expired":
		if p.Transaction != "" || p.State == "expired" && p.QuoteExpiresUnix > r.ObservedUnix {
			return ErrControl
		}
	case "pending", "confirmed", "closed", "disputed":
		if p.Transaction != "sim-tx-"+hex.EncodeToString(p.TermsSha256) || p.State == "pending" && r.PendingUnits < p.TotalUnits ||
			p.State == "confirmed" && r.EscrowUnits < p.TotalUnits ||
			p.State == "disputed" && (p.OrphanedBlockHash == "" || p.TotalUnits != r.DisputedUnits) {
			return ErrControl
		}
		if p.State == "closed" {
			used := uint64(p.ServedHours) * r.HourlyUnits
			if p.RefundedUnits != p.TotalUnits-used || p.TreasuryUnits != used/100 || p.BurnedUnits != used/100*4 ||
				p.ProviderUnits != used/100*95 || p.RefundedUnits > r.RefundedUnits || p.ProviderUnits > r.ProviderUnits {
				return ErrControl
			}
		}
	default:
		return ErrControl
	}
	return nil
}
