package main

import (
	"errors"
	"fmt"
	"math/big"
	"strings"

	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
)

// The signed deadline starts at preparation. The escrow clock starts later,
// after the owner has reviewed and activated the release. This is a suggested
// term only. The wallet verifies the remaining lifetime again before a charge.
func hostingHours(r *pb.DeploymentTermsReply) int {
	if !r.GetLocalEvm() {
		return 0
	}
	hours := int(r.Seconds / 3600)
	if hours > 24 {
		return hours - 24
	}
	return max(0, hours-1)
}

func hostingCost(r *pb.DeploymentTermsReply, hours int) (string, error) {
	if r == nil {
		return "", errors.New("hosting terms unavailable")
	}
	if !r.LocalEvm {
		return "no local EVM payment requested by this node", nil
	}
	if hours < 1 || hours > rpc.LocalPaymentMaxHours || hours*3600 >= int(r.Seconds) {
		return "", errors.New("allow at least two hours of signed runtime for paid hosting")
	}
	if !rpc.ValidLocalPaymentLimit(r.PricePerSlotWei) {
		return "", errors.New("invalid hosting price")
	}
	rate, _ := new(big.Int).SetString(r.PricePerSlotWei, 10)
	amount := new(big.Int).Mul(rate, big.NewInt(int64(hours)*3))
	if amount.BitLen() > 256 {
		return "", errors.New("hosting price is too large")
	}
	units := amount.String()
	if len(units) <= 18 {
		units = strings.Repeat("0", 19-len(units)) + units
	}
	point := len(units) - 18
	value := strings.TrimRight(strings.TrimRight(units[:point]+"."+units[point:], "0"), ".")
	mode := "direct gas"
	if r.Sponsored {
		mode = "sponsored gas"
	}
	unit := "hours"
	if hours == 1 {
		unit = "hour"
	}
	return fmt.Sprintf("%s test BUNKER for %d %s across 3 slots (%s, local chain 31337). Estimate only", value, hours, unit, mode), nil
}

func hostingHint(r *pb.DeploymentTermsReply, agent, release string, hours int) string {
	if !r.GetLocalEvm() {
		return ""
	}
	return fmt.Sprintf("No charge submitted. Review the quote with bunker wallet evm quote %s --release %s --hours %d --node <profile>. Fund the draft before resuming.", agent, release, hours)
}
