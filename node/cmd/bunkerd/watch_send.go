package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"bunker.local/node/internal/appclient"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

var (
	errWatchArgs     = errors.New("invalid watcher report arguments")
	errWatchDelivery = errors.New("watcher delivery unconfirmed")
)

type watchSendOptions struct {
	dir, reader, activation, member      string
	probe, provider, evidence, shareWith string
}

type watchResult struct {
	Observation string `json:"observation"`
	Reported    bool   `json:"reported"`
}

func watchCommand() *cobra.Command {
	var o watchSendOptions
	cmd := &cobra.Command{
		Use: "report-watch", Short: "Probe one invited provider or report conflicting lease acceptances",
		Long: "Use a stopped watcher's transport identity for one outbound research observation. A failed transport probe supplies a hint only. Sharing both signed public leases reveals provider and requester keys, resource terms, identifiers and times to the chosen reader. The reader rechecks all evidence independently.",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 0 {
				return errWatchArgs
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), 12*time.Second)
			defer cancel()
			out, err := o.run(ctx)
			if err != nil {
				return err
			}
			if err := json.NewEncoder(cmd.OutOrStdout()).Encode(out); err != nil {
				if out.Reported {
					return errWatchDelivery
				}
				return errCheckOutput
			}
			return nil
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return errWatchArgs })
	bind := paperFlags(cmd, "", errWatchArgs)
	bind("profile", &o.dir, unix.PathMax-1, "Absolute path to the stopped watcher profile")
	bind("reader", &o.reader, 129, "Invited reader PEERHEX@LOOPBACK_MULTIADDR")
	bind("activation", &o.activation, 64, "Expected activation SHA-256 in lowercase hex")
	bind("member", &o.member, 1, "Signed member ordinal, 1 through 4")
	bind("probe", &o.probe, 129, "Probe one invited provider PEERHEX@LOOPBACK_MULTIADDR")
	bind("provider", &o.provider, 64, "Expected provider public key for the evidence")
	bind("evidence", &o.evidence, unix.PathMax-1, "Absolute path to two proposal and receipt pairs, one lowercase hex envelope per line")
	bind("share-with", &o.shareWith, 64, "Authorize sharing both signed public leases with this independently pinned reader key")
	return cmd
}

func watchContact(value string) (p2p.Contact, error) {
	var key [32]byte
	pub, address, ok := strings.Cut(value, "@")
	if !ok || !readerDigest(pub, &key) {
		return p2p.Contact{}, errWatchArgs
	}
	c := p2p.Contact{PublicKey: key[:], Addrs: []string{address}}
	if p2p.ValidateContact(c) != nil {
		return p2p.Contact{}, errWatchArgs
	}
	return c, nil
}

func (o watchSendOptions) run(ctx context.Context) (out watchResult, err error) {
	if err := ctx.Err(); err != nil {
		return out, err
	}
	var activation, provider [32]byte
	ordinal := uint32(stageNumber(o.member))
	reader, err := watchContact(o.reader)
	if err != nil || ordinal < 1 || ordinal > 4 || !readerDigest(o.activation, &activation) ||
		!filepath.IsAbs(o.dir) || filepath.Clean(o.dir) != o.dir || o.dir == "/" {
		return out, errWatchArgs
	}
	cfg := p2p.Config{Network: "research", Enabled: true, OutboundOnly: true, Invited: []ed25519.PublicKey{reader.PublicKey}}
	var probe p2p.Contact
	var evidence *routing.Conflict
	if o.probe != "" {
		probe, err = watchContact(o.probe)
		if err != nil || o.provider != "" || o.evidence != "" || o.shareWith != "" ||
			bytes.Equal(reader.PublicKey, probe.PublicKey) {
			return out, errWatchArgs
		}
		provider = [32]byte(probe.PublicKey)
		cfg.Invited = append(cfg.Invited, probe.PublicKey)
	} else {
		if !readerDigest(o.provider, &provider) || !records.ValidIssuer(provider[:]) || bytes.Equal(reader.PublicKey, provider[:]) ||
			!filepath.IsAbs(o.evidence) || filepath.Clean(o.evidence) != o.evidence ||
			o.shareWith != hex.EncodeToString(reader.PublicKey) {
			return out, errWatchArgs
		}
		evidence, err = readWatchConflict(ctx, o.evidence, provider, ordinal)
		if err != nil {
			return out, err
		}
	}
	raw, err := appclient.EncodeWatch(activation, ordinal, provider, evidence)
	if err != nil {
		return out, errWatchArgs
	}

	// The profile remains locked until the host and its peer identity close.
	p, err := profile.OpenExisting(o.dir)
	if errors.Is(err, profile.ErrLocked) {
		return out, profile.ErrLocked
	}
	if err != nil {
		return out, errProfile
	}
	defer func() {
		if p.Close() != nil {
			err = errors.Join(err, errShutdown)
		}
	}()
	id, err := peer.LoadExisting(p.Dir())
	if err != nil {
		return out, errIdentity
	}
	defer func() {
		if id.Close() != nil {
			err = errors.Join(err, errShutdown)
		}
	}()
	key := [32]byte(id.Public())
	if key == provider || bytes.Equal(reader.PublicKey, key[:]) {
		return out, errWatchArgs
	}
	if err := storage.CheckStoppedPeer(ctx, p.Dir(), key); err != nil {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		return out, errStorage
	}
	host, err := p2p.Start(ctx, id, cfg)
	if err != nil {
		return out, errTransport
	}
	defer func() {
		if host.Close() != nil {
			err = errors.Join(err, errShutdown)
		}
	}()
	out.Observation = "conflict"
	if evidence == nil {
		_, err := host.Probe(ctx, probe)
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		switch {
		case err == nil:
			return watchResult{Observation: "reachable"}, nil
		case errors.Is(err, p2p.ErrProbe), errors.Is(err, context.DeadlineExceeded):
			out.Observation = "unreachable"
		default:
			return out, errTransport
		}
	}
	if err := host.SendWatch(ctx, reader, raw); err != nil {
		// Loss of the final acknowledgement need not imply non-delivery.
		return out, errWatchDelivery
	}
	out.Reported = true
	return out, nil
}

// Verify both signatures on each proposal before sharing any lease data.
// The provider-signed receipt identifies the requester. Only the reader can
// establish that a receipt matches the owner-approved activation.
func readWatchConflict(ctx context.Context, path string, provider [32]byte, ordinal uint32) (*routing.Conflict, error) {
	raw, err := readerFile(ctx, path, 4*(peer.MaxProposalBytes+peer.MaxReceiptBytes)+4)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errWatchArgs
	}
	lines := strings.SplitN(strings.TrimSuffix(string(raw), "\n"), "\n", 5)
	if len(lines) != 4 {
		return nil, errWatchArgs
	}
	var pair routing.Conflict
	for i, line := range lines {
		dst, max := &pair[i/2].Proposal, peer.MaxProposalBytes
		if i%2 == 1 {
			dst, max = &pair[i/2].Receipt, peer.MaxReceiptBytes
		}
		if len(line) == 0 || len(line) > 2*max {
			return nil, errWatchArgs
		}
		data, err := hex.DecodeString(line)
		if err != nil || hex.EncodeToString(data) != line {
			return nil, errWatchArgs
		}
		*dst = data
	}
	first, err := records.OpenTyped[peer.LeaseReceipt](pair[0].Receipt, provider[:])
	if err != nil {
		return nil, errWatchArgs
	}
	request, err := peer.OpenLeaseRequest(pair[0].Proposal, first.Requester[:])
	slot := request.Slot
	expected := ordinal
	if expected == 4 {
		expected = 1
	}
	now := time.Now()
	if err != nil || slot.Network != "research" || slot.Provider != provider || slot.Slot != expected ||
		(slot.Requester == provider) != (ordinal == 1) || now.UnixMilli() < slot.StartsMS {
		return nil, errWatchArgs
	}
	for i, claim := range pair {
		ack, err := peer.VerifyLease(slot, claim.Proposal, claim.Receipt, now)
		if err != nil || i == 1 && ack.ProposalHash == first.ProposalHash {
			return nil, errWatchArgs
		}
	}
	return &pair, nil
}
