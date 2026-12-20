package rpc

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"strings"

	"bunker.local/node/internal/chain/base"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

const LocalPaymentMaxHours = 366 * 24

// A valid decimal uint256 has at most 78 digits and exactly one encoding.
func paymentUnits(value string) *big.Int {
	if len(value) == 0 || len(value) > 78 {
		return nil
	}
	n, ok := new(big.Int).SetString(value, 10)
	if !ok || n.Sign() < 0 || n.BitLen() > 256 || n.String() != value {
		return nil
	}
	return n
}

// ValidLocalPaymentLimit requires an explicit positive ceiling for each charge.
func ValidLocalPaymentLimit(value string) bool {
	return value != "0" && paymentUnits(value) != nil
}

func checkLocalPaymentRequest(q *v1.LocalPaymentRequest) error {
	if !validControlProof(q.Header) || q.Hours > LocalPaymentMaxHours {
		return ErrControl
	}
	if q.Action != "prepare" && q.Purpose != "" {
		return ErrControl
	}
	if q.Action == "pair" || q.Action == "authorize" {
		if len(q.Signature) != 65 || len(q.PermitSignature) != 0 && (q.Action != "authorize" || len(q.PermitSignature) != 65) {
			return ErrControl
		}
	} else if len(q.Signature) != 0 || len(q.PermitSignature) != 0 {
		return ErrControl
	}
	switch q.Action {
	case "challenge", "balance", "pair", "disconnect", "authorize":
		if len(q.Agent) == 0 && len(q.Release) == 0 && q.Hours == 0 && q.MaxWei == "" {
			return nil
		}
		return ErrControl
	}
	if !validCommitment(q.Agent) || !validCommitment(q.Release) {
		return ErrControl
	}
	action := q.Action
	if action == "prepare" {
		switch q.Purpose {
		case "activate", "refund":
			if q.Hours == 0 && q.MaxWei == "" {
				return nil
			}
			return ErrControl
		case "fund", "extend":
			action = q.Purpose
		default:
			return ErrControl
		}
	}
	switch action {
	case "status", "refund":
		if q.Hours == 0 && q.MaxWei == "" {
			return nil
		}
	case "quote":
		if q.Hours != 0 && q.MaxWei == "" {
			return nil
		}
	case "fund", "extend":
		if q.Hours != 0 && ValidLocalPaymentLimit(q.MaxWei) {
			return nil
		}
	}
	return ErrControl
}

func paymentHex(value string, length int) bool {
	if len(value) != length*2 || value == strings.Repeat("0", length*2) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && value == strings.ToLower(value)
}

func paymentAddress(value string) bool {
	return strings.HasPrefix(value, "0x") && paymentHex(value[2:], 20)
}

// CheckLocalPaymentReply bounds every value before CLI output. Only the local
// chain can satisfy this protocol, even when a public network uses the same ABI.
func CheckLocalPaymentReply(r *v1.LocalPaymentReply) error {
	if r == nil || r.Generation == 0 || !ValidRequestID(r.RequestId) || len(r.Profile) > 64 || !identifier.MatchString(r.Profile) ||
		r.ChainId != 31337 || r.Hours > LocalPaymentMaxHours ||
		!paymentAddress(r.Payer) || !paymentAddress(r.Token) || !paymentAddress(r.Escrow) ||
		r.Payer == r.Token || r.Payer == r.Escrow || r.Token == r.Escrow ||
		r.TxHash != "" && (!strings.HasPrefix(r.TxHash, "0x") || !paymentHex(r.TxHash[2:], 32)) {
		return ErrControl
	}
	cost := paymentUnits(r.CostWei)
	deposit, spent, refunded := paymentUnits(r.DepositedWei), paymentUnits(r.SpentWei), paymentUnits(r.RefundedWei)
	if deposit == nil || spent == nil || refunded == nil || paymentUnits(r.BalanceWei) == nil ||
		paymentUnits(r.AllowanceWei) == nil || cost == nil || spent.Cmp(deposit) > 0 {
		return ErrControl
	}
	if r.Sponsor != "" && (!paymentAddress(r.Sponsor) || r.Sponsor == r.Payer || r.Sponsor == r.Escrow || r.Sponsor == r.Token) || r.Paired && r.Sponsor == "" {
		return ErrControl
	}
	if r.TypedData != nil || r.PermitTypedData != nil {
		if r.Action != "prepare" || r.TypedData == nil || (r.PermitTypedData != nil) != (r.PermitDigest != "") ||
			len(r.TypedData) > 2048 || len(r.PermitTypedData) > 2048 || len(r.Decision) > 960 {
			return ErrControl
		}
		// Accept only the exact documents reconstructed from the payment
		// terms. Arbitrary JSON, alternate domains and extra fields fail.
		auth, permit, err := base.TypedData(r.Decision, r.CostWei, r.Digest, r.PermitDigest)
		if err != nil || !bytes.Equal(auth, r.TypedData) || !bytes.Equal(permit, r.PermitTypedData) {
			return ErrControl
		}
	}
	if r.Action == "challenge" || r.Action == "prepare" {
		if r.Sponsor == "" || r.TxHash != "" || len(r.Decision) > 960 || len(r.Digest) != 66 || !strings.HasPrefix(r.Digest, "0x") || !paymentHex(r.Digest[2:], 32) {
			return ErrControl
		}
		if r.PermitDigest != "" && (!strings.HasPrefix(r.PermitDigest, "0x") || !paymentHex(r.PermitDigest[2:], 32)) {
			return ErrControl
		}
		for _, c := range r.Decision {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == 'B' || c == '-' || c == ':') {
				return ErrControl
			}
		}
		fields := strings.Split(r.Decision, ":")
		if r.Action == "challenge" {
			if r.Paired || r.PermitDigest != "" || len(fields) != 10 || fields[0] != "Bunker-local-pair-v1" {
				return ErrControl
			}
		} else if !r.Paired || len(fields) != 19 || fields[0] != "Bunker-local-pay-v1" || fields[8] != "0x"+r.Agent || fields[9] != "0x"+r.Release {
			return ErrControl
		}
		if fields[1] != "31337" || fields[2] != r.Payer || fields[4] != r.Token || fields[5] != r.Escrow || fields[6] != r.Sponsor {
			return ErrControl
		}
	} else if r.Decision != "" || r.Digest != "" || r.PermitDigest != "" {
		return ErrControl
	}
	switch r.Action {
	case "pair", "authorize":
		if !r.Paired {
			return ErrControl
		}
	case "disconnect":
		if r.Paired || r.Sponsor == "" {
			return ErrControl
		}
	}
	switch r.Action {
	case "balance", "pair", "challenge", "disconnect", "authorize":
		if r.Agent != "" || r.Release != "" || r.State != "missing" || r.Hours != 0 || r.TxHash != "" ||
			r.CostWei != "0" || deposit.Sign() != 0 || refunded.Sign() != 0 {
			return ErrControl
		}
		return nil
	}
	if !paymentHex(r.Agent, 32) || !paymentHex(r.Release, 32) {
		return ErrControl
	}
	if r.State != "refunded" && refunded.Sign() != 0 || r.State != "missing" && (r.Hours == 0 || deposit.Sign() == 0) {
		return ErrControl
	}
	switch r.State {
	case "missing":
		if deposit.Sign() != 0 || r.Action != "quote" && r.Action != "prepare" && r.Hours != 0 {
			return ErrControl
		}
	case "funded":
		if spent.Sign() != 0 {
			return ErrControl
		}
	case "active":
	case "refunded":
		if new(big.Int).Add(spent, refunded).Cmp(deposit) != 0 {
			return ErrControl
		}
	default:
		return ErrControl
	}
	switch r.Action {
	case "prepare":
		if r.State == "refunded" || (r.PermitDigest != "") != (cost.Sign() > 0) {
			return ErrControl
		}
	case "quote":
		if r.Hours == 0 || r.TxHash != "" || cost.Sign() == 0 || r.State == "refunded" {
			return ErrControl
		}
	case "status":
		if r.CostWei != "0" || r.TxHash != "" {
			return ErrControl
		}
	case "fund":
		if (r.State != "funded" && r.State != "active") || cost.Cmp(deposit) != 0 {
			return ErrControl
		}
	case "extend":
		if r.State != "active" || cost.Sign() == 0 || cost.Cmp(deposit) >= 0 {
			return ErrControl
		}
	case "refund":
		revoked := r.State == "missing" && r.AllowanceWei == "0"
		if (r.State != "refunded" && !revoked) || r.CostWei != "0" {
			return ErrControl
		}
	default:
		return ErrControl
	}
	return nil
}
