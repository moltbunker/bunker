//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/privatefs"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

// A one-shot foreground CLI process. The terminal runs only this packaged
// executable. No shell command, input bytes or credentials cross the socket.
type desktopReview struct {
	Action, Owner, Agent, Name, File, Peer, Binding, Digest string
	Vault, Profile, ProfileID, Decision                     string
	Generation                                              uint64 `json:"generation,string"`
	Revision                                                uint64
	Seconds, Days                                           int64
	Artifact                                                bool
}

var errReview = errors.New("desktop review unavailable")

func init() { terminalReview = reviewTerminal }

func reviewTerminal(ctx context.Context, socket string) error {
	dir := filepath.Dir(socket)
	if filepath.Dir(dir) != "/private/tmp" || !strings.HasPrefix(filepath.Base(dir), "bnk-review-") ||
		filepath.Base(socket) != "review.sock" || filepath.Clean(socket) != socket || !privatefs.RuntimeDir(dir) {
		return errReview
	}
	cmd := &cobra.Command{}
	cmd.SetIn(os.Stdin)
	if _, _, err := storageTerminal(cmd); err != nil {
		return errReview
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", socket)
	if err != nil {
		return errReview
	}
	defer c.Close()
	if c.SetDeadline(time.Now().Add(10*time.Second)) != nil {
		return errReview
	}
	// The random challenge is read from the private launcher, never argv.
	token := os.Getenv("BUNKER_REVIEW_TOKEN")
	if len(token) != 64 || parseStorageID(token) == nil {
		return errReview
	}
	if _, err = fmt.Fprintln(c, token); err != nil {
		return errReview
	}
	var q desktopReview
	dec := json.NewDecoder(io.LimitReader(c, 32<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || c.SetDeadline(time.Time{}) != nil {
		return errReview
	}
	go func() {
		// Closing the window or changing daemon generations cancels a prompt.
		var b [1]byte
		_, _ = c.Read(b[:])
		cancel()
	}()
	cmd.SetContext(ctx)
	var output bytes.Buffer
	cmd.SetOut(&output)
	defer func() { clear(output.Bytes()) }()
	if err := q.run(cmd); err != nil || ctx.Err() != nil || output.Len() > 250<<10 || !json.Valid(output.Bytes()) {
		return errReview
	}
	if c.SetWriteDeadline(time.Now().Add(5*time.Second)) != nil {
		return errReview
	}
	_, err = c.Write(output.Bytes())
	return err
}

func (q desktopReview) run(cmd *cobra.Command) error {
	if q.Action != "discover" && (!filepath.IsAbs(q.Vault) || filepath.Clean(q.Vault) != q.Vault || filepath.Base(q.Vault) != "owner.vault") {
		return errReview
	}
	p := &product{dir: q.Profile, json: true, reviewBoot: q.Generation, reviewProfile: q.ProfileID}
	if q.Action == "wallet-address" || q.Action == "wallet-sign" {
		return q.wallet(cmd, p)
	}
	if q.Generation == 0 || q.ProfileID == "" || !filepath.IsAbs(q.Profile) || filepath.Clean(q.Profile) != q.Profile {
		return errReview
	}
	c := p.control()
	if err := c.call(cmd.Context(), func(ctx context.Context, client *api.Client) error {
		h := client.Header("")
		if h.Profile != q.ProfileID {
			return errReview
		}
		status, e := client.GetStatus(ctx, &pb.StatusRequest{Header: h})
		if e != nil || status.Generation != q.Generation {
			return errReview
		}
		return nil
	}); err != nil {
		return errReview
	}
	switch q.Action {
	case "kit-make", "kit-check", "kit-restore":
		action := map[string]pb.RecoveryKitRequest_Action{
			"kit-make":    pb.RecoveryKitRequest_ACTION_MAKE,
			"kit-check":   pb.RecoveryKitRequest_ACTION_CHECK,
			"kit-restore": pb.RecoveryKitRequest_ACTION_RESTORE,
		}[q.Action]
		key, err := c.kitSigner(cmd.Context(), action, q.Vault)
		if err != nil {
			return err
		}
		return p.emit(cmd, map[string]string{"owner": key, "kit": strings.TrimPrefix(q.Action, "kit-")})
	case "allow", "seal":
		if parseStorageID(q.Agent) == nil || parseStorageID(q.Owner) == nil {
			return errReview
		}
		p.reviewOwner = q.Owner
		return p.changeDataGrant(cmd, q.Agent, q.Vault, q.Action == "allow")
	case "discover", "init", "list", "put", "get", "delete", "renew", "erase", "handoff", "recover", "export", "run",
		"secret-list", "secret-set", "secret-remove", "secret-revoke", "secret-grant", "secret-use", "secret-run":
		if q.Seconds < 0 || q.Seconds > 30*86400 {
			return errReview
		}
		o := storageOptions{owner: q.Owner, file: q.File, peer: q.Peer, binding: q.Binding, digest: q.Digest, revision: q.Revision, days: q.Days,
			duration: time.Duration(q.Seconds) * time.Second, artifact: q.Artifact}
		args := []string{q.Agent}
		if q.Name != "" {
			args = append(args, q.Name)
		}
		request, err := o.request(q.Action, args)
		if err != nil {
			return err
		}
		return p.runStorage(cmd, q.Vault, request)
	default:
		return errReview
	}
}

// Only the independently pinned authority reads the vault. Its signature is
// returned to the purchase controller, never to the renderer or a file.
func (q desktopReview) wallet(cmd *cobra.Command, p *product) error {
	in, saved, err := storageTerminal(cmd)
	if err != nil || storageSigner == nil || !privatefs.RuntimeDir(filepath.Dir(q.Vault)) {
		return errReview
	}
	args := []string{q.Action, q.Vault}
	if q.Action == "wallet-sign" {
		if len(q.Decision) == 0 || len(q.Decision) > 16384 {
			return errReview
		}
		args = append(args, q.Decision)
	} else if q.Decision != "" {
		return errReview
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), 4*time.Minute)
	defer cancel()
	child, err := storageSigner(ctx, args)
	if err != nil {
		return errReview
	}
	defer unix.IoctlSetTermios(0, ioctlSetTermios, saved)
	child.Env, child.Dir, child.Stdin = []string{}, "/", in
	out, err := child.Output()
	defer clear(out)
	if err != nil || len(out) > 261 {
		return errReview
	}
	if q.Action == "wallet-address" {
		if !bytes.HasPrefix(out, []byte("0x")) {
			return errReview
		}
		raw, e := identity.DecodeApproval(out[2:])
		if e != nil || len(raw) != 20 {
			return errReview
		}
		return p.emit(cmd, map[string]string{"address": "0x" + hex.EncodeToString(raw)})
	}
	raw, err := identity.DecodeApproval(out)
	defer clear(raw)
	if err != nil || len(raw) != 65 && len(raw) != 130 {
		return errReview
	}
	return p.emit(cmd, map[string]string{"signature": hex.EncodeToString(raw)})
}
