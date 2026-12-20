package rpc

import (
	"bytes"
	"strings"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func TestLocalPaymentWire(t *testing.T) {
	const max = "115792089237316195423570985008687907853269984665640564039457584007913129639935"
	const overflow = "115792089237316195423570985008687907853269984665640564039457584007913129639936"
	q := &v1.LocalPaymentRequest{Header: &v1.Header{Major: Major, Profile: "local", RequestId: "test"},
		Action: "fund", Agent: bytes.Repeat([]byte{1}, 32), Release: bytes.Repeat([]byte{2}, 32), Hours: 8784, MaxWei: max}
	r := &v1.LocalPaymentReply{RequestId: "test", Profile: "local", Generation: 1, ChainId: 31337,
		Agent: strings.Repeat("01", 32), Release: strings.Repeat("02", 32), Action: "refund", State: "refunded", Hours: 8784,
		BalanceWei: "900719925474099300001", AllowanceWei: "0", CostWei: "0", DepositedWei: "26352", SpentWei: "101", RefundedWei: "26251",
		Payer: "0x" + strings.Repeat("a", 40), Token: "0x" + strings.Repeat("b", 40), Escrow: "0x" + strings.Repeat("c", 40), TxHash: "0x" + strings.Repeat("d", 64)}
	for _, msg := range []proto.Message{q, r} {
		raw, err := proto.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}
		dst := msg.ProtoReflect().New().Interface()
		if err := DecodeControl(raw, dst); err != nil || !proto.Equal(dst, msg) {
			t.Fatalf("round trip %T: %v", msg, err)
		}
		for _, raw := range [][]byte{append(bytes.Clone(raw), raw...), append(bytes.Clone(raw), 0xF8, 0x07, 0x01)} {
			if DecodeControl(raw, dst) == nil || !proto.Equal(dst, msg) {
				t.Errorf("accepted unknown or duplicate field for %T", msg)
			}
		}
	}
	for _, limit := range []string{"", "0", "01", "-1", "+1", "1.0", "1e18", " 1", overflow, strings.Repeat("9", 79)} {
		copy := proto.Clone(q).(*v1.LocalPaymentRequest)
		copy.MaxWei = limit
		if CheckRequest(copy) == nil {
			t.Errorf("accepted ceiling %q", limit)
		}
	}
	for _, change := range []func(*v1.LocalPaymentRequest){
		func(q *v1.LocalPaymentRequest) { q.Agent = make([]byte, 32) },
		func(q *v1.LocalPaymentRequest) { q.Release = q.Release[:31] },
		func(q *v1.LocalPaymentRequest) { q.Hours++ },
		func(q *v1.LocalPaymentRequest) { q.Hours = 0 },
		func(q *v1.LocalPaymentRequest) { q.Action = "balance" },
		func(q *v1.LocalPaymentRequest) { q.Action = "status" },
		func(q *v1.LocalPaymentRequest) { q.Action = "quote" },
		func(q *v1.LocalPaymentRequest) { q.Action = "transfer" },
	} {
		copy := proto.Clone(q).(*v1.LocalPaymentRequest)
		change(copy)
		if CheckRequest(copy) == nil {
			t.Errorf("accepted malformed %s request", copy.Action)
		}
	}
	for label, change := range map[string]func(*v1.LocalPaymentReply){
		"wrong chain":      func(r *v1.LocalPaymentReply) { r.ChainId = 8453 },
		"address format":   func(r *v1.LocalPaymentReply) { r.Token = strings.ToUpper(r.Token) },
		"same address":     func(r *v1.LocalPaymentReply) { r.Escrow = r.Token },
		"null transaction": func(r *v1.LocalPaymentReply) { r.TxHash = "0x" + strings.Repeat("0", 64) },
		"malformed units":  func(r *v1.LocalPaymentReply) { r.CostWei = "00" },
		"overflow":         func(r *v1.LocalPaymentReply) { r.AllowanceWei = overflow },
		"missing refund":   func(r *v1.LocalPaymentReply) { r.RefundedWei = "0" },
		"overpayment":      func(r *v1.LocalPaymentReply) { r.SpentWei = "26353" },
		"wrong phase":      func(r *v1.LocalPaymentReply) { r.State = "active" },
		"wrong action":     func(r *v1.LocalPaymentReply) { r.Action = "fund" },
		"unknown action":   func(r *v1.LocalPaymentReply) { r.Action = "transfer" },
	} {
		copy := proto.Clone(r).(*v1.LocalPaymentReply)
		change(copy)
		if CheckLocalPaymentReply(copy) == nil {
			t.Errorf("accepted %s", label)
		}
	}
	r.State, r.Hours, r.DepositedWei, r.SpentWei, r.RefundedWei = "missing", 0, "0", "0", "0"
	if err := CheckLocalPaymentReply(r); err != nil {
		t.Fatal("failed to recognize revoked approval", err)
	}
	r.AllowanceWei = "1"
	if CheckLocalPaymentReply(r) == nil {
		t.Fatal("accepted incomplete revocation")
	}
	r.Action, r.TxHash, r.Agent, r.Release = "balance", "", "", ""
	if err := CheckLocalPaymentReply(r); err != nil {
		t.Fatal("balance", err)
	}
	r.Hours = 1
	if CheckLocalPaymentReply(r) == nil {
		t.Fatal("accepted lease hours in a balance reply")
	}
}
