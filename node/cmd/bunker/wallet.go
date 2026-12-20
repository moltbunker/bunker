package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"bunker.local/node/internal/api"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wallet"
	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var walletLabel = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)

func walletCommand(p *product) *cobra.Command {
	const profile = " --node /tmp/test-wallet"
	c := &cobra.Command{
		Use: "wallet", GroupID: groupKeys, Short: "Inspect a SIM wallet or local test-chain escrow",
		Long:    "Use wallet evm with a local test chain. Other wallet commands use a dedicated bunkerd wallet-sim profile. Both use disposable test funds and require --node.",
		Example: "bunker wallet" + profile + "\tShow the balance and latest operation",
		Args:    noArgs,
	}
	c.RunE = func(cmd *cobra.Command, args []string) error { return p.walletRun(cmd, args, walletOptions{}) }
	c.AddCommand(localPaymentCommand(p))
	for _, spec := range []struct{ name, short string }{
		{"operation", "Look up one simulated operation"},
		{"quote", "Price three simulated slots for a number of hours"},
		{"request", "Reserve the quoted SIM balance"},
		{"cancel", "Cancel a quote or release a reservation"},
		{"submit", "Record a pending simulated transfer"},
		{"settle", "Move a pending transfer into simulated escrow"},
		{"refund", "Close the order and return unserved hours"},
		{"reorg", "Simulate a fork replacing the latest unclosed deposit"},
		{"reconcile", "Recover the same simulated deposit on the new branch"},
	} {
		arg, example := "operation", " op1"
		if spec.name == "quote" {
			arg, example = "order", " order1 --id op1 --hours 720"
		}
		var options walletOptions
		sub := &cobra.Command{Use: spec.name + " " + arg, Short: spec.short, Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error { return p.walletRun(cmd, args, options) }}
		switch spec.name {
		case "quote":
			bindUniqueString(sub, "id", "Unique operation ID for this quote", &options.id)
			bindUniqueString(sub, "hours", "Whole hours to reserve, from 1 to 8784", &options.hours)
			bindUniqueString(sub, "offer", "Provider's signed SIM offer in lowercase hex", &options.offer)
			bindUniqueString(sub, "max-units", "Maximum total SIM approved for this offer", &options.limit)
		case "operation":
		default:
			bindUniqueString(sub, "digest", "Exact lowercase hex digest of the quoted terms", &options.digest)
			example += " --digest DIGEST"
			if spec.name == "submit" {
				sub.Flags().BoolVar(&options.signature, "signature-stdin", false, "Read a single SIM payer signature as one lowercase hex line from a pipe")
			}
			if spec.name == "refund" {
				bindUniqueString(sub, "served-hours", "Simulated whole hours delivered, including zero", &options.hours)
				example += " --served-hours 24"
			}
		}
		sub.Example = "bunker wallet " + spec.name + example + profile + "\t" + spec.short
		c.AddCommand(sub)
	}
	return c
}

type walletOptions struct {
	id, hours, digest, offer, limit string
	signature                       bool
}

func (p *product) walletRun(cmd *cobra.Command, args []string, options walletOptions) error {
	if !filepath.IsAbs(p.dir) {
		return errors.New("use --node with the absolute path of a running wallet simulator")
	}
	var id, order string
	var hours uint32
	var digest []byte
	var offer []byte
	var limit uint64

	if len(args) > 0 {
		id = args[0]
		if !walletLabel.MatchString(id) {
			return errors.New("use a short lowercase word with letters, digits or hyphens")
		}
	}
	if cmd.Name() == "quote" {
		order, id = id, options.id
		if !walletLabel.MatchString(id) {
			return errors.New("give the operation a short lowercase --id")
		}
		if cmd.Flags().Changed("offer") || cmd.Flags().Changed("max-units") {
			var err error
			limit, err = strconv.ParseUint(options.limit, 10, 64)
			if err != nil || limit == 0 || limit > wallet.MaxCredit || strconv.FormatUint(limit, 10) != options.limit ||
				options.offer == "" || len(options.offer) > 2*wallet.MaxOfferBytes {
				return errors.New("provide a signed --offer and a positive whole SIM limit with --max-units")
			}
			offer, err = hex.DecodeString(options.offer)
			if err != nil || hex.EncodeToString(offer) != options.offer {
				return errors.New("use lowercase hex for --offer")
			}
		}
	}
	if cmd.Name() == "quote" || cmd.Name() == "refund" {
		flag := "hours"
		if cmd.Name() == "refund" {
			flag = "served-hours"
		}
		value := options.hours
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil || n > 8784 || n == 0 && flag == "hours" || strconv.FormatUint(n, 10) != value {
			return fmt.Errorf("use --%s with a whole number of hours up to 8784", flag)
		}
		hours = uint32(n)
	}
	if cmd.Flags().Lookup("digest") != nil {
		value := options.digest
		digest, _ = hex.DecodeString(value)
		if len(digest) != 32 || hex.EncodeToString(digest) != value {
			return errors.New("give --digest the 64 lowercase hex characters from the quote")
		}
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Second)
	defer cancel()
	var signature []byte
	if options.signature {
		var err error
		signature, err = readBuildApproval(ctx, cmd.InOrStdin())
		defer clear(signature)
		if err != nil || len(signature) != ed25519.SignatureSize {
			return errors.New("pipe one SIM payer signature as 128 lowercase hex characters followed by a newline")
		}
	}
	client, err := api.Dial(ctx, p.dir, "cli")
	if err != nil {
		return errors.New("cannot reach this wallet simulator. Check --node and start bunkerd wallet-sim")
	}
	defer client.Close()
	h := client.Header("")
	action := &v1.WalletAction{Header: h, OperationId: id, TermsSha256: digest, PayerSignature: signature}
	var snapshot *v1.WalletSnapshot
	switch cmd.Name() {
	case "wallet", "operation":
		snapshot, err = client.GetWallet(ctx, &v1.WalletQuery{Header: h, OperationId: id})
	case "quote":
		snapshot, err = client.QuotePayment(ctx, &v1.WalletQuoteRequest{Header: h, OperationId: id, Order: order, Hours: hours, SignedOffer: offer, MaxUnits: limit})
	case "request":
		snapshot, err = client.RequestPayment(ctx, action)
	case "cancel":
		snapshot, err = client.CancelPayment(ctx, action)
	case "submit":
		snapshot, err = client.SubmitSimulatedPayment(ctx, action)
	case "settle":
		snapshot, err = client.SettleSimulatedPayment(ctx, action)
	case "reorg":
		snapshot, err = client.ReorganizeSimulatedPayment(ctx, action)
	case "reconcile":
		snapshot, err = client.ReconcileSimulatedPayment(ctx, action)
	case "refund":
		snapshot, err = client.RefundSimulatedPayment(ctx, &v1.WalletRefundRequest{Header: h, OperationId: id, TermsSha256: digest, ServedHours: hours})
	default:
		return errUnknownCommand
	}
	if err != nil {
		return walletError(err)
	}
	return p.showWallet(cmd, snapshot)
}

func walletError(err error) error {
	switch status.Code(err) {
	case codes.PermissionDenied:
		return errors.New("SIM approval refused. Check wallet operation and use --signature-stdin only with a fresh payer decision")
	case codes.Unimplemented:
		return errors.New("this node is not running the wallet simulator")
	case codes.NotFound:
		return errors.New("simulated operation not found")
	case codes.InvalidArgument:
		return errors.New("check the order, hours, offer expiry, SIM limit and terms digest")
	case codes.AlreadyExists:
		return errors.New("that order or operation ID already has different terms")
	case codes.FailedPrecondition:
		return errors.New("cannot advance this simulated payment. Check its state, hours and quote expiry")
	case codes.ResourceExhausted:
		return errors.New("insufficient SIM balance or simulator order limit reached")
	default:
		return errors.New("cannot verify the simulated result. Check wallet operation before retrying")
	}
}

func (p *product) showWallet(cmd *cobra.Command, r *v1.WalletSnapshot) error {
	q := r.Payment
	if p.json {
		// Decimal strings preserve every uint64 even in JavaScript.
		d := func(n uint64) string { return strconv.FormatUint(n, 10) }
		view := map[string]any{
			"request_id": r.RequestId, "profile": r.Profile, "generation": d(r.Generation), "revision": d(r.Revision), "observed_unix": d(r.ObservedUnix),
			"head_number": d(r.HeadNumber), "head_hash": r.HeadHash, "disputed_units": d(r.DisputedUnits), "disputed_operation_id": r.DisputedOperationId,
			"network": r.Network, "account": r.Account, "asset": r.Asset, "hourly_units": d(r.HourlyUnits), "initial_units": d(r.InitialUnits),
			"offer_issuer": hex.EncodeToString(r.OfferIssuer), "payer": hex.EncodeToString(r.Payer),
			"available_units": d(r.AvailableUnits), "reserved_units": d(r.ReservedUnits), "pending_units": d(r.PendingUnits),
			"escrow_units": d(r.EscrowUnits), "provider_units": d(r.ProviderUnits), "burned_units": d(r.BurnedUnits),
			"treasury_units": d(r.TreasuryUnits), "refunded_units": d(r.RefundedUnits), "payment": nil,
		}
		if q != nil {
			view["payment"] = map[string]any{
				"decision": hex.EncodeToString(q.Decision), "operation_id": q.OperationId, "order": q.Order, "state": q.State, "hours": q.Hours, "served_hours": q.ServedHours,
				"total_units": d(q.TotalUnits), "terms_sha256": hex.EncodeToString(q.TermsSha256), "quote_expires_unix": d(q.QuoteExpiresUnix),
				"signed_offer": hex.EncodeToString(q.SignedOffer), "max_units": d(q.MaxUnits), "slots": 3, "auto_renew": false, "cancellation": wallet.UnservedHours,
				"block_number": d(q.BlockNumber), "block_hash": q.BlockHash, "orphaned_block_hash": q.OrphanedBlockHash,
				"transaction": q.Transaction, "nonce": d(q.Nonce), "provider_units": d(q.ProviderUnits), "burned_units": d(q.BurnedUnits),
				"treasury_units": d(q.TreasuryUnits), "refunded_units": d(q.RefundedUnits),
			}
		}
		return p.emit(cmd, view)
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Local simulation · SIM has no monetary value\n%s  %s  revision %d\n", r.Network, r.Account, r.Revision)
	fmt.Fprintf(out, "Available %d SIM   Reserved %d   Pending %d   Escrow %d\n", r.AvailableUnits, r.ReservedUnits, r.PendingUnits, r.EscrowUnits)
	if len(r.OfferIssuer) > 0 {
		fmt.Fprintf(out, "Required offer issuer %x\n", r.OfferIssuer)
	}
	if len(r.Payer) > 0 {
		fmt.Fprintf(out, "Required SIM payer %x\n", r.Payer)
	}
	if r.DisputedUnits != 0 {
		fmt.Fprintf(out, "Disputed %d SIM   Spending paused until you reconcile %s\n", r.DisputedUnits, r.DisputedOperationId)
	}
	fmt.Fprintf(out, "Providers %d   Burned %d   Treasury %d   Refunded to date %d\n", r.ProviderUnits, r.BurnedUnits, r.TreasuryUnits, r.RefundedUnits)
	if q != nil {
		fmt.Fprintf(out, "\n%s · %s · %s\n%d hours × %d SIM for three slots = %d SIM\n", q.OperationId, q.Order, q.State, q.Hours, r.HourlyUnits, q.TotalUnits)
		if len(q.SignedOffer) > 0 {
			fmt.Fprintf(out, "Limit %d SIM · No renewal · Unserved whole hours refunded\n", q.MaxUnits)
		}
		if q.State == "quoted" || q.State == "reserved" {
			fmt.Fprintf(out, "Quote expires %s\n", time.Unix(int64(q.QuoteExpiresUnix), 0).UTC().Format(time.RFC3339))
		}
		if len(q.Decision) > 0 {
			fmt.Fprintln(out, "Review the SIM payer decision with --json and submit the separate signature with --signature-stdin.")
		}
		if q.BlockNumber != 0 {
			fmt.Fprintf(out, "Confirmed in simulated block %d  %s\n", q.BlockNumber, q.BlockHash)
		}
		if q.State == "closed" {
			fmt.Fprintf(out, "Served %d hours   Returned %d SIM\n", q.ServedHours, q.RefundedUnits)
		}
		fmt.Fprintf(out, "Digest %x\n", q.TermsSha256)
	}
	return nil
}
