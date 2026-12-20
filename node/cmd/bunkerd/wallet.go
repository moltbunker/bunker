package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/wallet"
	"github.com/spf13/cobra"
)

func walletSimulationCommand() *cobra.Command {
	var dir string
	var issuer, payer []byte
	var credit, hourly uint64
	cmd := &cobra.Command{
		Use: "wallet-sim", Short: "Run an isolated wallet simulator with zero-value SIM units",
		Long: "Use a new empty profile and specify both amounts once. Omit both amounts to reopen that simulator. No chain, agents or provider service runs.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return startWalletSimulation(cmd.Context(), dir, credit, hourly, issuer, payer, cmd.OutOrStdout())
		},
	}
	cmd.Flags().Func("profile", "Absolute path of a dedicated simulation profile", func(v string) error {
		if v == "" || dir != "" {
			return errProfile
		}
		dir = v
		return nil
	})
	amount := func(dst *uint64) func(string) error {
		return func(v string) error {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil || n == 0 || *dst != 0 || strconv.FormatUint(n, 10) != v {
				return errProfile
			}
			*dst = n
			return nil
		}
	}
	cmd.Flags().Func("credit-units", "Initial balance in whole SIM units", amount(&credit))
	cmd.Flags().Func("hourly-units", "Combined hourly rate for three simulated slots, a positive multiple of 300", amount(&hourly))
	cmd.Flags().Func("offer-issuer", "On creation, require SIM offers from this Ed25519 public key in lowercase hex", func(v string) error {
		key, err := hex.DecodeString(v)
		if err != nil || issuer != nil || !records.ValidIssuer(key) || hex.EncodeToString(key) != v {
			return errProfile
		}
		issuer = key
		return nil
	})
	cmd.Flags().Func("payer", "On creation, require an independent disposable payer's Ed25519 public key in lowercase hex", func(v string) error {
		key, err := hex.DecodeString(v)
		if err != nil || payer != nil || !records.ValidIssuer(key) || hex.EncodeToString(key) != v {
			return errProfile
		}
		payer = key
		return nil
	})
	return cmd
}

// Keep the simulator out of ordinary node startup, including peer transport,
// signing, agent execution and real provider capacity.
func runWalletSimulation(ctx context.Context, dir string, credit, hourly uint64, ready io.Writer) error {
	return startWalletSimulation(ctx, dir, credit, hourly, nil, nil, ready)
}

func startWalletSimulation(ctx context.Context, dir string, credit, hourly uint64, issuer, payer []byte, ready io.Writer) error {
	create := credit != 0 || hourly != 0
	if dir == "" || create && !wallet.ValidFunding(credit, hourly) || len(issuer) != 0 && (!create || !records.ValidIssuer(issuer)) ||
		len(payer) != 0 && (!create || !wallet.ValidPayer(payer, issuer)) {
		return errProfile
	}
	open := profile.OpenExisting
	if create {
		open = profile.Open
	}
	startup, cancel := context.WithTimeout(ctx, startupLimit)
	defer cancel()
	if err := startup.Err(); err != nil {
		return err
	}
	p, err := open(dir)
	if err != nil {
		return fmt.Errorf("%w: %w", errProfile, err)
	}
	defer p.Close()
	store, err := storage.OpenWalletSimulation(startup, p.Dir(), create)
	if err != nil {
		return fmt.Errorf("%w: %w", errStorage, err)
	}
	defer store.Close()
	if create {
		// Storage enrollment needs a public pin. No corresponding peer
		// identity is ever saved or attached to the control server.
		pub, key, err := ed25519.GenerateKey(nil)
		clear(key)
		if err != nil || store.BindPeer(startup, pub) != nil {
			return errIdentity
		}
	}
	profileID := fmt.Sprintf("%x", sha256.Sum256([]byte(p.Dir())))
	sim, err := wallet.OpenWithPins(startup, store, profileID, credit, hourly, issuer, payer, store.Generation())
	if err != nil {
		return fmt.Errorf("%w: %w", errStorage, err)
	}
	server, err := api.Start(api.Config{State: store.Store, Dir: p.Dir(), WalletSimulation: sim})
	if err != nil {
		return fmt.Errorf("%w: %w", errTransport, err)
	}
	cancel()
	slog.New(slog.NewJSONHandler(ready, nil)).Info("ready", "network", wallet.Network, "asset", wallet.Asset)
	err = server.Wait(ctx)
	end, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer finish()
	if server.Shutdown(end) != nil || store.Shutdown(end) != nil {
		return errShutdown
	}
	return err
}
