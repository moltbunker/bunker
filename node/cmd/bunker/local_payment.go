package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/chain/base"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

type localPaymentOptions struct {
	agent, release, purpose, hours, limit string
	signatureStdin                        bool
	typedData                             bool
}

var addLocalWalletCommands func(*product, *cobra.Command)

func localPaymentCommand(p *product) *cobra.Command {
	c := &cobra.Command{
		Use: "evm", Short: "Manage agent escrow on a disposable local EVM",
		Long:    "Use --node to select a running test node. Prices are in the smallest BUNKER unit (10⁻¹⁸ BUNKER). Funding and activation are separate.",
		Example: "bunker wallet evm balance --node /tmp/test-node\tCheck the test payer before funding an agent",
		Args:    noArgs,
	}
	for _, action := range []struct{ name, short string }{
		{"balance", "Show the local test payer's BUNKER balance and allowance"},
		{"challenge", "Request a one-time challenge for the test payer"},
		{"pair", "Pair the test payer using the signed challenge"},
		{"disconnect", "End the pairing and discard queued authorizations"},
		{"authorize", "Queue a signed payment decision for a separate action"},
	} {
		var opt localPaymentOptions
		sub := &cobra.Command{
			Use: action.name, Short: action.short, Args: noArgs,
			RunE: func(cmd *cobra.Command, _ []string) error { return p.localPayment(cmd, opt) },
		}
		example := "bunker wallet evm " + action.name
		if action.name == "pair" || action.name == "authorize" {
			help := "Read a 65-byte signature from a private pipe as one lowercase hex line"
			if action.name == "authorize" {
				help += ". Append the permit signature on the same line for fund or extend"
			}
			sub.Flags().BoolFunc("signature-stdin", help, func(value string) error {
				if value != "true" || opt.signatureStdin {
					return errOption
				}
				opt.signatureStdin = true
				return nil
			})
			example += " --signature-stdin"
		}
		sub.Example = example + " --node /tmp/test-node --json\t" + action.short
		c.AddCommand(sub)
	}
	for _, action := range []struct{ name, short string }{
		{"prepare", "Review the exact agent operation before signing"},
		{"quote", "Quote a target total term for all three slots"},
		{"fund", "Fund a deployment without activating it"},
		{"status", "Show the balance and agent escrow"},
		{"extend", "Increase an active deployment to a new total term"},
		{"refund", "Close the escrow and refund unsettled units to its owner"},
	} {
		var opt localPaymentOptions
		sub := &cobra.Command{
			Use: action.name + " AGENT", Short: action.short, Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				opt.agent = args[0]
				return p.localPayment(cmd, opt)
			},
		}
		example := "bunker wallet evm " + action.name + " AGENT --release HEX"
		bindUniqueString(sub, "release", "Exact release digest in lowercase hex", &opt.release)
		if action.name == "prepare" {
			sub.Flags().BoolVar(&opt.typedData, "typed-data", false, "Include EIP-712 documents for an external wallet with --json")
			bindUniqueString(sub, "for", "Operation to sign (fund, activate, extend or refund)", &opt.purpose)
			example += " --for fund"
		}
		if action.name == "quote" || action.name == "fund" || action.name == "extend" || action.name == "prepare" {
			bindUniqueString(sub, "hours", "Target total hours, from 1 through 8784", &opt.hours)
			example += " --hours 720"
		}
		if action.name == "fund" || action.name == "extend" || action.name == "prepare" {
			bindUniqueString(sub, "max-wei", "Maximum additional charge in smallest BUNKER units", &opt.limit)
			example += " --max-wei UNITS"
		}
		sub.Example = example + " --node /tmp/test-node --json" + "\t" + action.short
		c.AddCommand(sub)
	}
	if addLocalWalletCommands != nil {
		addLocalWalletCommands(p, c)
	}
	return c
}

func (p *product) localPayment(cmd *cobra.Command, opt localPaymentOptions) error {
	if !filepath.IsAbs(p.dir) {
		return errors.New("use --node with the absolute path of a running local EVM profile")
	}
	q := &v1.LocalPaymentRequest{Action: cmd.Name(), MaxWei: opt.limit, Purpose: opt.purpose}
	action := q.Action
	if action == "prepare" {
		if opt.typedData && !p.json {
			return errors.New("use --typed-data with --json")
		}
		action = q.Purpose
		switch action {
		case "fund", "extend":
		case "activate", "refund":
			if opt.hours != "" || opt.limit != "" {
				return errors.New("use --hours and --max-wei only when preparing fund or extend")
			}
		default:
			return errors.New("use --for fund, activate, extend or refund")
		}
	}
	switch q.Action {
	case "challenge", "pair", "disconnect", "authorize", "balance":
	default:
		var id, digest [32]byte
		if !decodePin(opt.agent, &id) || !decodePin(opt.release, &digest) {
			return errors.New("supply AGENT and --release as nonzero 64-character lowercase hex values")
		}
		q.Agent, q.Release = id[:], digest[:]
	}
	if action == "quote" || action == "fund" || action == "extend" {
		n, err := strconv.ParseUint(opt.hours, 10, 32)
		if err != nil || n == 0 || n > rpc.LocalPaymentMaxHours || strconv.FormatUint(n, 10) != opt.hours {
			return errors.New("use --hours for the target total from 1 through 8784")
		}
		q.Hours = uint32(n)
	}
	if (action == "fund" || action == "extend") && !rpc.ValidLocalPaymentLimit(opt.limit) {
		return errors.New("use --max-wei for the positive decimal ceiling on this charge")
	}
	if action == "pair" || action == "authorize" {
		if !opt.signatureStdin {
			return errors.New("use --signature-stdin with a private pipe from the signer")
		}
		raw, err := readPaymentProof(cmd.Context(), action, func(ctx context.Context) ([]byte, error) {
			return readBuildApproval(ctx, cmd.InOrStdin())
		})
		defer clear(raw)
		if err != nil {
			return err
		}
		q.Signature, q.PermitSignature = raw[:65], raw[65:]
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
	defer cancel()
	client, err := api.Dial(ctx, p.dir, "cli")
	if err != nil {
		return errors.New("cannot reach this node. Check --node and the local test profile")
	}
	defer client.Close()
	q.Header = client.Header("")
	r, err := client.LocalPayment(ctx, q)
	if err != nil {
		return localPaymentError(err)
	}
	return p.showLocalPayment(cmd, r, opt.typedData)
}

// Human review and kit confirmation can outlast the RPC timeout. Bound
// the pipe separately, then open the control connection only after review.
func readPaymentProof(parent context.Context, action string, read func(context.Context) ([]byte, error)) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Minute)
	defer cancel()
	raw, err := read(ctx)
	if ctx.Err() != nil {
		clear(raw)
		return nil, ctx.Err()
	}
	if err != nil || len(raw) != 65 && (action != "authorize" || len(raw) != 130) {
		clear(raw)
		return nil, errors.New("pipe one lowercase hex line containing the signature and any required permit")
	}
	for i := 64; i < len(raw); i += 65 {
		if raw[i] != 27 && raw[i] != 28 {
			clear(raw)
			return nil, errors.New("each signature must end with recovery byte 1b or 1c")
		}
	}
	return raw, nil
}

func localPaymentError(err error) error {
	if status.Code(err) == codes.Unavailable && status.Convert(err).Message() == "extension delivery" {
		return errors.New("escrow was extended, but some hosts have not confirmed the deadline. Keep the node running and check wallet evm status")
	}
	switch status.Code(err) {
	case codes.Unimplemented:
		return errors.New("local EVM payments are disabled on this node")
	case codes.PermissionDenied:
		return errors.New("local payment refused. Check the CLI profile and permissions")
	case codes.InvalidArgument:
		return errors.New("check the agent, release, hours and payment limit")
	case codes.NotFound:
		return errors.New("no local escrow found for this release")
	case codes.AlreadyExists:
		return errors.New("this release has different payment terms")
	case codes.FailedPrecondition:
		return errors.New("this action is unavailable in the current agent or escrow state. Check wallet evm status")
	case codes.ResourceExhausted:
		return errors.New("payment exceeds the available BUNKER balance or --max-wei limit")
	default:
		return errors.New("cannot verify the local payment result. Check wallet evm status before retrying")
	}
}

func (p *product) showLocalPayment(cmd *cobra.Command, r *v1.LocalPaymentReply, typed bool) error {
	if p.json {
		// Preserve the wire field names and all decimal strings, including zero.
		data, err := (protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}).Marshal(r)
		if err != nil {
			return errOutput
		}
		if typed {
			var fields map[string]json.RawMessage
			if json.Unmarshal(data, &fields) != nil {
				return errOutput
			}
			auth, permit, err := base.TypedData(r.Decision, r.CostWei, r.Digest, r.PermitDigest)
			if err != nil {
				return errors.New("cannot match external wallet data to this payment")
			}
			fields["typed_data"] = auth
			if permit != nil {
				fields["permit_typed_data"] = permit
			}
			return p.emit(cmd, fields)
		}
		return p.emit(cmd, json.RawMessage(data))
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Local EVM %d · test BUNKER in smallest units\n", r.ChainId)
	fmt.Fprintf(out, "Payer %s\nToken %s\nEscrow %s\n", r.Payer, r.Token, r.Escrow)
	if r.Sponsor != "" {
		fmt.Fprintf(out, "Sponsor %s   Paired %t\n", r.Sponsor, r.Paired)
	}
	fmt.Fprintf(out, "Balance %s   Allowance %s\n", r.BalanceWei, r.AllowanceWei)
	if r.Decision != "" {
		fmt.Fprintf(out, "Decision %s\nDigest %s\n", r.Decision, r.Digest)
		if r.PermitDigest != "" {
			fmt.Fprintf(out, "Permit digest %s\n", r.PermitDigest)
		}
	}
	switch r.Action {
	case "authorize":
		fmt.Fprintln(out, "Authorization queued. Run the approved action to submit it.")
		return nil
	case "challenge", "pair", "disconnect", "balance":
		return nil
	}
	fmt.Fprintf(out, "%s  %s  %d hours   Cost %s\n", r.Action, r.State, r.Hours, r.CostWei)
	fmt.Fprintf(out, "Agent %s\nRelease %s\n", r.Agent, r.Release)
	fmt.Fprintf(out, "Deposited %s   Spent %s   Refunded %s\n", r.DepositedWei, r.SpentWei, r.RefundedWei)
	if r.TxHash != "" {
		fmt.Fprintf(out, "Transaction %s\n", r.TxHash)
	}
	return nil
}
