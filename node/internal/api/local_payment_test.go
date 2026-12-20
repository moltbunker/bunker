package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/chain/base"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestLocalPaymentPermissions(t *testing.T) {
	for _, action := range []string{"balance", "status", "challenge", "pair", "disconnect", "prepare", "authorize", "quote", "fund", "extend", "refund"} {
		q := &v1.LocalPaymentRequest{Header: &v1.Header{Major: rpc.Major, Profile: "fixture", RequestId: "request"}, Action: action}
		switch action {
		case "pair", "authorize":
			q.Signature = bytes.Repeat([]byte{1}, 65)
		case "balance", "disconnect", "challenge":
		default:
			q.Agent, q.Release = bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
		}
		if action == "prepare" {
			q.Purpose = "refund"
		}
		if action == "quote" || action == "fund" || action == "extend" {
			q.Hours = 1
		}
		if action == "fund" || action == "extend" {
			q.MaxWei = "1"
		}
		for _, role := range []string{"desktop", "cli", "lifecycle", "unknown"} {
			want := role == "cli" || role == "lifecycle" || role == "desktop" && (action == "status" || action == "balance")
			if recognized, ok := agentAccess(v1.Control_LocalPayment_FullMethodName, role, q); !recognized || ok != want {
				t.Errorf("%s %s access %v", role, action, ok)
			}
			if _, ok := agentAccess(v1.Control_GetWallet_FullMethodName, role, q); ok {
				t.Fatal("mismatched method")
			}
			c := &control{auth: &auth{profile: "fixture", generation: 1}}
			called := false
			c.cfg.LocalPayment = func(context.Context, *v1.LocalPaymentRequest) (*v1.LocalPaymentReply, error) {
				called = true
				return nil, status.Error(codes.ResourceExhausted, "sensitive fixture detail")
			}
			ctx := context.WithValue(t.Context(), callerKey{}, "caller")
			ctx = context.WithValue(ctx, roleKey{}, role)
			if role == "lifecycle" {
				for _, opt := range [][2]bool{{false, false}, {true, false}, {false, true}} {
					c.cfg.DesktopLifecycle, c.cfg.LocalPaymentSponsored = opt[0], opt[1]
					if _, err := c.LocalPayment(ctx, q); !errors.Is(err, denied) || called {
						t.Errorf("%s reached payment handler without both grants", action)
					}
				}
			}
			c.cfg.DesktopLifecycle, c.cfg.LocalPaymentSponsored = true, true
			_, err := c.LocalPayment(ctx, q)
			if called != want || err == nil || strings.Contains(err.Error(), "sensitive") || want && status.Code(err) != codes.ResourceExhausted {
				t.Errorf("%s %s: %v", role, action, err)
			}
		}
	}
}

func TestLocalPaymentDesktopSigningDocuments(t *testing.T) {
	addr := func(digit string) string { return "0x" + strings.Repeat(digit, 40) }
	cfg := base.Config{
		Genesis: "0x" + strings.Repeat("a", 64),
		Payer:   addr("1"), Token: addr("2"), Escrow: addr("3"), Sponsor: addr("4"),
		TokenHash: "0x" + strings.Repeat("b", 64), EscrowHash: "0x" + strings.Repeat("c", 64),
		Providers: [3]string{addr("5"), addr("6"), addr("7")}, HourlyPerSlot: "100",
	}
	c := &control{auth: &auth{profile: "fixture", generation: 42}}
	c.cfg.DesktopLifecycle, c.cfg.LocalPaymentSponsored = true, true
	for _, action := range []string{"fund", "activate", "extend", "refund"} {
		q := &v1.LocalPaymentRequest{
			Header: &v1.Header{Major: rpc.Major, Profile: "fixture", RequestId: "request"},
			Action: "prepare", Purpose: action, Agent: agentPin(1), Release: agentPin(2),
		}
		order := base.Call{Action: action, ID: fmt.Sprintf("0x%x", q.Agent), Release: fmt.Sprintf("0x%x", q.Release)}
		r := &v1.LocalPaymentReply{
			ChainId: 31337, Action: "prepare", Payer: cfg.Payer, Token: cfg.Token, Escrow: cfg.Escrow, Sponsor: cfg.Sponsor,
			Agent: order.ID[2:], Release: order.Release[2:], Paired: true, Hours: 2, State: "active",
			BalanceWei: "1000", AllowanceWei: "0", CostWei: "0", DepositedWei: "600", SpentWei: "0", RefundedWei: "0",
		}
		var permitNonce uint64
		switch action {
		case "fund", "extend":
			if action == "fund" {
				order.Action, r.State, r.DepositedWei = "reserve", "missing", "0"
			} else {
				r.Hours += 2
			}
			permitNonce, order.Hours, order.Amount = 1, 2, "600"
			q.Hours, q.MaxWei, r.CostWei = r.Hours, "600", order.Amount
		case "activate":
			r.State = "funded"
		}
		now := uint64(time.Now().Unix())
		proposal, err := base.BuildProposal(cfg, order, 3, permitNonce, now+600)
		if err != nil {
			t.Fatal(err)
		}
		r.Digest, r.PermitDigest = proposal.Digest, proposal.PermitDigest
		r.Decision = fmt.Sprintf("Bunker-local-pay-v1:31337:%s:%s:%s:%s:%s:%s:%s:%s:%s:%s:%s:%s:%d:3:%d:%d:%d",
			cfg.Payer, cfg.Genesis, cfg.Token, cfg.Escrow, cfg.Sponsor, order.Action, order.ID, order.Release,
			cfg.Providers[0], cfg.Providers[1], cfg.Providers[2], cfg.HourlyPerSlot, order.Hours, permitNonce, proposal.Deadline, now+120)
		c.cfg.LocalPayment = func(context.Context, *v1.LocalPaymentRequest) (*v1.LocalPaymentReply, error) {
			return proto.Clone(r).(*v1.LocalPaymentReply), nil
		}
		ctx := context.WithValue(t.Context(), callerKey{}, "caller")
		rpcCall := func(role string) *v1.LocalPaymentReply {
			t.Helper()
			result, err := c.LocalPayment(context.WithValue(ctx, roleKey{}, role), q)
			if err != nil {
				t.Fatalf("%s %s: %v", role, action, err)
			}
			raw, err := proto.Marshal(result)
			roundTrip := new(v1.LocalPaymentReply)
			if err != nil || rpc.DecodeControl(raw, roundTrip) != nil || !proto.Equal(result, roundTrip) {
				t.Fatalf("invalid %s %s round trip", role, action)
			}
			return roundTrip
		}
		cli := rpcCall("cli")
		if cli.TypedData != nil || cli.PermitTypedData != nil || checkLocalPaymentReply(q, cli, 42, "lifecycle") == nil {
			t.Fatal("missing desktop signing documents accepted")
		}
		got := rpcCall("lifecycle")
		if !bytes.Contains(got.TypedData, []byte(`"primaryType":"Sponsored"`)) || (permitNonce != 0) != bytes.Contains(got.PermitTypedData, []byte(`"primaryType":"Permit"`)) {
			t.Fatal("wrong wallet approval", action)
		}
		if checkLocalPaymentReply(q, got, 42, "cli") == nil {
			t.Fatal("CLI accepted desktop documents")
		}
		for _, change := range []func(*v1.LocalPaymentReply){
			func(v *v1.LocalPaymentReply) { v.TypedData = append(v.TypedData, ' ') },
			func(v *v1.LocalPaymentReply) { v.PermitTypedData = []byte{} },
			func(v *v1.LocalPaymentReply) { v.TypedData = nil },
			func(v *v1.LocalPaymentReply) { v.Digest = cfg.Genesis },
			func(v *v1.LocalPaymentReply) { v.Decision = strings.Replace(v.Decision, cfg.Sponsor, addr("8"), 1) },
		} {
			bad := proto.Clone(got).(*v1.LocalPaymentReply)
			change(bad)
			if checkLocalPaymentReply(q, bad, 42, "lifecycle") == nil {
				t.Fatal("accepted altered payment", action)
			}
		}
	}
}

func TestLocalPaymentReplyBindsRequest(t *testing.T) {
	q := &v1.LocalPaymentRequest{Header: &v1.Header{Major: rpc.Major, Profile: "fixture", RequestId: "request"}, Action: "fund",
		Agent: bytes.Repeat([]byte{1}, 32), Release: bytes.Repeat([]byte{2}, 32), Hours: 1, MaxWei: "300"}
	r := &v1.LocalPaymentReply{RequestId: "request", Profile: "fixture", Generation: 42, Action: "fund", Hours: 1, State: "funded", ChainId: 31337,
		Agent: strings.Repeat("01", 32), Release: strings.Repeat("02", 32), Payer: "0x" + strings.Repeat("a", 40), Token: "0x" + strings.Repeat("b", 40), Escrow: "0x" + strings.Repeat("c", 40),
		BalanceWei: "500", AllowanceWei: "0", CostWei: "300", DepositedWei: "300", SpentWei: "0", RefundedWei: "0", TxHash: "0x" + strings.Repeat("a", 64)}
	if err := checkLocalPaymentReply(q, r, 42, "cli"); err != nil {
		t.Fatal(err)
	}
	for label, change := range map[string]func(*v1.LocalPaymentReply){
		"boot":    func(r *v1.LocalPaymentReply) { r.Generation++ },
		"profile": func(r *v1.LocalPaymentReply) { r.Profile = "elsewhere" },
		"request": func(r *v1.LocalPaymentReply) { r.RequestId = "another" },
		"action":  func(r *v1.LocalPaymentReply) { r.Action = "quote"; r.TxHash = "" },
		"agent":   func(r *v1.LocalPaymentReply) { r.Agent = r.Release },
		"release": func(r *v1.LocalPaymentReply) { r.Release = r.Agent },
		"hours":   func(r *v1.LocalPaymentReply) { r.Hours++ },
		"cost":    func(r *v1.LocalPaymentReply) { r.CostWei = "303"; r.DepositedWei = "303" },
	} {
		copy := proto.Clone(r).(*v1.LocalPaymentReply)
		change(copy)
		if checkLocalPaymentReply(q, copy, 42, "cli") == nil {
			t.Errorf("accepted mismatched %s", label)
		}
	}
}
