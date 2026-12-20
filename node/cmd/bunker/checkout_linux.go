package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"strconv"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/chain/base"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

func init() {
	addLocalWalletCommands = func(p *product, root *cobra.Command) {
		var path string
		address := &cobra.Command{
			Use: "address", Short: "Read the disposable payer address from your recovery-backed vault", Args: noArgs,
			Example: "bunker wallet evm address --vault /home/test/keys/owner.vault\tCheck your local payer",
			RunE: func(cmd *cobra.Command, _ []string) error {
				raw, err := linuxAuthority(cmd, path, "wallet-address", "")
				if err != nil {
					return err
				}
				if len(raw) != 20 {
					return errors.New("invalid wallet address")
				}
				value := "0x" + hex.EncodeToString(raw)
				if p.json {
					return p.emit(cmd, map[string]string{"address": value})
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), value)
				return err
			},
		}
		address.Flags().StringVar(&path, "vault", linuxDefaultVault(), "Encrypted owner.vault with a recovery kit")
		root.AddCommand(address, linuxCheckoutCommand(p))
	}
}

type checkoutOptions struct {
	release, hours, limit, vault string
	plan, refund                 bool
}

func linuxCheckoutCommand(p *product) *cobra.Command {
	var opt checkoutOptions
	cmd := &cobra.Command{
		Use: "checkout AGENT", Args: cobra.ExactArgs(1),
		Short: "Review and pay for a sponsored test deployment or refund a stopped one",
		Long:  "Use --plan to check the total term without signing. A new charge needs an exact release, a maximum additional amount and separate wallet confirmation. A funded draft still needs bunker resume for owner approval.",
		Example: "bunker wallet evm checkout AGENT --release HEX --hours 720 --plan --node /tmp/test-node\tPreview the additional charge\n" +
			"bunker wallet evm checkout AGENT --release HEX --hours 720 --max-wei UNITS --node /tmp/test-node\tReview and fund or extend\n" +
			"bunker wallet evm checkout AGENT --release HEX --refund --node /tmp/test-node\tRefund a stopped deployment",
		RunE: func(cmd *cobra.Command, args []string) error {
			return opt.run(cmd, p, args[0])
		},
	}
	bindUniqueString(cmd, "release", "Exact release digest from deploy", &opt.release)
	bindUniqueString(cmd, "hours", "Target total hours, including hours already paid", &opt.hours)
	bindUniqueString(cmd, "max-wei", "Maximum additional BUNKER base units", &opt.limit)
	cmd.Flags().StringVar(&opt.vault, "vault", linuxDefaultVault(), "Recovery-backed owner.vault for the test payer")
	cmd.Flags().BoolVar(&opt.plan, "plan", false, "Check the additional cost without authorizing a payment")
	cmd.Flags().BoolVar(&opt.refund, "refund", false, "Approve a refund after stopping the deployment")
	cmd.MarkFlagsMutuallyExclusive("max-wei", "plan", "refund")
	cmd.MarkFlagsMutuallyExclusive("hours", "refund")
	return cmd
}

type checkout struct {
	cmd            *cobra.Command
	client         *api.Client
	vault          string
	agent, release []byte
	generation     uint64
}

func (c *checkout) call(action, purpose string, hours uint32, limit string, signature []byte) (*pb.LocalPaymentReply, error) {
	ctx, cancel := context.WithTimeout(c.cmd.Context(), 15*time.Second)
	defer cancel()
	q := &pb.LocalPaymentRequest{Header: c.client.Header(""), Action: action, Purpose: purpose, Hours: hours, MaxWei: limit}
	switch action {
	case "pair", "authorize":
		if len(signature) != 65 && len(signature) != 130 {
			return nil, errors.New("wallet approval unavailable")
		}
		q.Signature, q.PermitSignature = signature[:65], signature[65:]
	case "challenge":
	default:
		q.Agent, q.Release = c.agent, c.release
	}
	r, err := c.client.LocalPayment(ctx, q)
	if err != nil {
		return nil, localPaymentError(err)
	}
	if c.generation != 0 && c.generation != r.Generation {
		return nil, errors.New("the daemon restarted. Check escrow status before continuing")
	}
	c.generation = r.Generation
	return r, nil
}

func (c *checkout) approve(action string, hours uint32, cost string) error {
	step, submit := "prepare", "authorize"
	if action == "pair" {
		step, submit, action = "challenge", "pair", ""
	}
	q, err := c.call(step, action, hours, cost, nil)
	if err != nil {
		return err
	}
	if step == "prepare" {
		if cost != "" && q.CostWei != cost {
			return errors.New("the charge changed. Review a new quote")
		}
		if _, _, err := base.TypedData(q.Decision, q.CostWei, q.Digest, q.PermitDigest); err != nil {
			return errors.New("cannot match the proposed payment to its approval")
		}
	}
	raw, err := linuxAuthority(c.cmd, c.vault, "wallet-sign", "", q.Decision)
	defer clear(raw)
	if err != nil {
		return err
	}
	size := 65
	if q.PermitDigest != "" {
		size += 65
	}
	if len(raw) != size {
		return errors.New("wallet returned an incomplete approval")
	}
	_, err = c.call(submit, "", 0, "", raw)
	return err
}

func (o checkoutOptions) run(cmd *cobra.Command, p *product, agent string) error {
	var id, digest [32]byte
	if !filepath.IsAbs(p.dir) || !decodePin(agent, &id) || !decodePin(o.release, &digest) {
		return errors.New("supply an absolute --node path, full agent ID and exact --release digest")
	}
	n, err := strconv.ParseUint(o.hours, 10, 32)
	if !o.refund && (err != nil || n == 0 || n > rpc.LocalPaymentMaxHours || strconv.FormatUint(n, 10) != o.hours) {
		return errors.New("use --hours for the target total from 1 through 8784")
	}
	if !o.refund && !o.plan && !rpc.ValidLocalPaymentLimit(o.limit) {
		return errors.New("choose --plan or set a positive additional charge limit with --max-wei")
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
	client, err := api.Dial(ctx, p.dir, "cli")
	cancel()
	if err != nil {
		return errors.New("cannot reach this node. Check --node and the local test profile")
	}
	defer client.Close()
	c := checkout{cmd: cmd, client: client, vault: o.vault, agent: id[:], release: digest[:]}
	r, err := c.call("status", "", 0, "", nil)
	if err != nil {
		return err
	}
	hours := uint32(n)
	if o.refund && r.State == "refunded" || !o.refund && r.State == "active" && hours == r.Hours {
		return p.showLocalPayment(cmd, r, false)
	}
	if r.Sponsor == "" && !o.plan {
		return errors.New("checkout needs a sponsored test wallet. Use wallet evm fund, extend or refund for direct mode")
	}
	var action, cost string
	switch {
	case o.refund:
		if r.State != "funded" && r.State != "active" {
			return errors.New("no escrow deposit to refund")
		}
		action = "refund"
	case r.State == "funded" && r.Hours == hours:
		// Previous funding succeeded. Never submit the charge a second time.
	case r.State == "missing" || r.State == "active" && hours > r.Hours:
		action = "fund"
		if r.State == "active" {
			action = "extend"
		}
		quote, err := c.call("quote", "", hours, "", nil)
		if err != nil {
			return err
		}
		if o.plan {
			return p.showLocalPayment(cmd, quote, false)
		}
		cost = quote.CostWei
		limit, _ := new(big.Int).SetString(o.limit, 10)
		amount, ok := new(big.Int).SetString(cost, 10)
		if !ok || amount.Sign() <= 0 || amount.Cmp(limit) > 0 {
			return errors.New("the quote exceeds the --max-wei limit or is invalid")
		}
	default:
		return errors.New("check escrow status. Resume a funded draft at its original term or extend an active one")
	}
	if o.plan {
		return p.showLocalPayment(cmd, r, false)
	}
	if !r.Paired {
		if err := c.approve("pair", 0, ""); err != nil {
			return err
		}
	}
	if action != "" {
		if err := c.approve(action, hours, cost); err != nil {
			return err
		}
		r, err = c.call(action, "", hours, cost, nil)
		if err != nil {
			return err
		}
	}
	if r.State == "funded" {
		if err := c.approve("activate", 0, ""); err != nil {
			return fmt.Errorf("escrow is funded. Retry checkout with the same term to approve activation: %w", err)
		}
		p.say(cmd, "Activation authorized. Run bunker resume "+agent+" --release "+o.release+" with this node and the release owner's vault.")
	}
	return p.showLocalPayment(cmd, r, false)
}
