package rpc

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func TestWalletWire(t *testing.T) {
	h := &v1.Header{Major: Major, Profile: "fixture", RequestId: "request"}
	digest := bytes.Repeat([]byte{1}, 32)
	for _, q := range []ControlRequest{
		&v1.WalletQuery{Header: h},
		&v1.WalletQuoteRequest{Header: h, OperationId: "op", Order: "order", Hours: 720},
		&v1.WalletAction{Header: h, OperationId: "op", TermsSha256: digest},
		&v1.WalletRefundRequest{Header: h, OperationId: "op", TermsSha256: digest, ServedHours: 24},
	} {
		raw, err := proto.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		dst := q.ProtoReflect().New().Interface()
		if err := DecodeControl(raw, dst); err != nil || !proto.Equal(dst, q) {
			t.Fatalf("round trip %T: %v", q, err)
		}
		for _, invalid := range [][]byte{append(bytes.Clone(raw), raw...), append(bytes.Clone(raw), 0xF8, 0x07, 0x01)} {
			if err := DecodeControl(invalid, dst); err == nil || !proto.Equal(dst, q) {
				t.Errorf("accepted unknown or duplicate field in %T", q)
			}
		}
	}
	for _, q := range []ControlRequest{
		&v1.WalletQuery{Header: h, OperationId: "bad input"},
		&v1.WalletQuoteRequest{Header: h, OperationId: "op", Order: "order", Hours: 8785},
		&v1.WalletQuoteRequest{Header: h, OperationId: "op", Order: "order", Hours: 1, MaxUnits: 300},
		&v1.WalletAction{Header: h, OperationId: "op", TermsSha256: make([]byte, 32)},
		&v1.WalletAction{Header: h, OperationId: "op", TermsSha256: digest[:31]},
		&v1.WalletRefundRequest{Header: h, OperationId: "op", TermsSha256: digest, ServedHours: 8785},
	} {
		if err := CheckRequest(q); err == nil {
			t.Fatalf("accepted invalid %T", q)
		}
	}
}

func TestWalletSnapshotAccounting(t *testing.T) {
	digest := bytes.Repeat([]byte{1}, 32)
	hash := strings.Repeat("a", 64)
	r := &v1.WalletSnapshot{RequestId: "request", Profile: "fixture", Generation: 2, Revision: 6, ObservedUnix: 1100,
		HeadNumber: 1, HeadHash: hash, Network: "bunker-sim-v1", Asset: "SIM", Account: "sim-" + strings.Repeat("b", 32),
		HourlyUnits: 300, InitialUnits: 1000000, AvailableUnits: 992800, ProviderUnits: 6840, BurnedUnits: 288, TreasuryUnits: 72, RefundedUnits: 208800,
		Payment: &v1.SimulatedPayment{OperationId: "op", Order: "order", State: "closed", Nonce: 2, BlockNumber: 1, BlockHash: hash,
			Hours: 720, TotalUnits: 216000, QuoteExpiresUnix: 1300, TermsSha256: digest, Transaction: "sim-tx-" + hex.EncodeToString(digest),
			ServedHours: 24, ProviderUnits: 6840, BurnedUnits: 288, TreasuryUnits: 72, RefundedUnits: 208800}}
	if err := CheckWalletSnapshot(r); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*v1.WalletSnapshot){
		"network":               func(r *v1.WalletSnapshot) { r.Network = "other" },
		"account":               func(r *v1.WalletSnapshot) { r.Account = "external" },
		"overflow":              func(r *v1.WalletSnapshot) { r.AvailableUnits = ^uint64(0) },
		"missing funds":         func(r *v1.WalletSnapshot) { r.AvailableUnits-- },
		"double count":          func(r *v1.WalletSnapshot) { r.EscrowUnits = 216000 },
		"incorrect fees":        func(r *v1.WalletSnapshot) { r.BurnedUnits--; r.ProviderUnits++ },
		"wrong order total":     func(r *v1.WalletSnapshot) { r.Payment.TotalUnits-- },
		"wrong transaction":     func(r *v1.WalletSnapshot) { r.Payment.Transaction = "other" },
		"wrong recipient split": func(r *v1.WalletSnapshot) { r.Payment.ProviderUnits-- },
		"wrong refund":          func(r *v1.WalletSnapshot) { r.Payment.RefundedUnits++ },
		"orphaned block":        func(r *v1.WalletSnapshot) { r.Payment.OrphanedBlockHash = r.HeadHash },
		"future block":          func(r *v1.WalletSnapshot) { r.Payment.BlockNumber++ },
		"wrong tip":             func(r *v1.WalletSnapshot) { r.HeadHash = strings.Repeat("c", 64) },
		"missing dispute":       func(r *v1.WalletSnapshot) { r.DisputedOperationId = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			copy := proto.Clone(r).(*v1.WalletSnapshot)
			mutate(copy)
			if CheckWalletSnapshot(copy) == nil {
				t.Fatal("invalid snapshot accepted")
			}
		})
	}
}
