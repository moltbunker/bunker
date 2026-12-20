//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	pb "bunker.local/node/internal/rpc/controlv1"
)

func dataCommand(p *product) *cobra.Command {
	root := &cobra.Command{
		Use: "data", GroupID: groupKeys, Short: "Manage encrypted agent storage and hosting node access",
		Long:    "Use discover to find agent IDs and list to see the current revision. Supply the owner's public key and full agent ID as lowercase hex. The separate allow and seal commands select a deployed agent by name or ID.",
		Example: "bunker data discover --owner OWNER\tFind recoverable agents\nbunker data list AGENT --owner OWNER\tSee the current revision",
	}
	root.AddCommand(
		storageCommand(p, "discover", "Find stored agents for the configured owner", ""),
		storageCommand(p, "init", "Create an encrypted store for one agent", " --days 30"),
		storageCommand(p, "list", "Show stored items and the current revision", ""),
		storageCommand(p, "put", "Store or replace an encrypted value or file", " --file /private/input --revision 1"),
		storageCommand(p, "run", "Run a pinned local WASM program on one encrypted value", " --program /private/agent.wasm --sha256 DIGEST --revision 1"),
		storageCommand(p, "get", "Open an item into a new private file", " --out /private/output"),
		storageCommand(p, "export", "Export the agent's data to a private destination", " --out /private/export"),
		storageCommand(p, "delete", "Delete one stored item", " --revision 2"),
		storageCommand(p, "renew", "Set a new expiry measured from today", " --days 30 --revision 2"),
		storageCommand(p, "handoff", "Transfer write access to another device", " --peer PEER --revision 2"),
		storageCommand(p, "recover", "Reclaim write access on this device", " --revision 2"),
		storageCommand(p, "erase", "Erase this agent's replicated store", " --revision 2"),
	)
	root.AddCommand(storageGrantCommands(p)...)
	return root
}

func secretCommand(p *product) *cobra.Command {
	root := &cobra.Command{
		Use: "secret", GroupID: groupKeys, Short: "Keep connector secrets on your device",
		Long:    "Use full lowercase hex IDs for the owner, agent and peer. Secret values come from private files and stay out of command arguments, output and replicated agent data.",
		Example: "bunker secret list AGENT --owner OWNER\tSee local secret names and grants",
	}
	root.AddCommand(
		storageCommand(p, "secret-set", "Read a secret from a private file and clear its previous grant", " --file /private/token"),
		storageCommand(p, "secret-list", "List this agent's local secret names and grants", ""),
		storageCommand(p, "secret-grant", "Authorize a connector for a limited time", " --peer PEER --binding search --for 5m"),
		storageCommand(p, "secret-use", "Use a grant with the configured connector", " --peer PEER --binding search"),
		storageCommand(p, "secret-run", "Let a pinned local WASM program request one granted connector call", " --program /private/agent.wasm --sha256 DIGEST --peer PEER --binding search"),
		storageCommand(p, "secret-revoke", "Withdraw the grant on a secret", ""),
		storageCommand(p, "secret-remove", "Remove the secret and its grant from this device", ""),
	)
	return root
}

type storageOptions struct {
	owner, vault, file, peer, binding, digest string
	days                                      int64
	duration                                  time.Duration
	revision                                  uint64
	artifact                                  bool
}

func storageCommand(p *product, action, summary, example string) *cobra.Command {
	verb, secret := strings.CutPrefix(action, "secret-")
	group := "data"
	if secret {
		group = "secret"
	}
	args := " AGENT"
	switch action {
	case "discover":
		args = ""
	case "put", "get", "run", "delete", "secret-set", "secret-grant", "secret-use", "secret-run", "secret-revoke", "secret-remove":
		args += " NAME"
	}
	o := new(storageOptions)
	cmd := &cobra.Command{
		Use: verb + args, Args: cobra.ExactArgs(strings.Count(args, " ")), Short: summary,
		Example: "bunker " + group + " " + verb + args + " --owner OWNER" + example + "\t" + summary,
		RunE: func(cmd *cobra.Command, args []string) error {
			q, err := o.request(action, args)
			if err != nil {
				return err
			}
			return p.runStorage(cmd, o.vault, q)
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.owner, "owner", "", "Owner public key (64 lowercase hex characters)")
	if action != "discover" {
		f.StringVar(&o.vault, "vault", "", "Path to owner.vault (default ~/.bunker-owner/owner.vault)")
	}
	switch action {
	case "put", "secret-set":
		f.StringVar(&o.file, "file", "", "Absolute path to a private input file")
	case "get", "export":
		f.StringVar(&o.file, "out", "", "New absolute destination in a private folder")
	case "run", "secret-run":
		f.StringVar(&o.file, "program", "", "Absolute path to a private WASM file (mode 0600 or 0400)")
		f.StringVar(&o.digest, "sha256", "", "Expected SHA-256 of that program (64 lowercase hex characters)")
	}
	switch action {
	case "put", "run", "delete", "renew", "handoff", "recover", "erase":
		f.Uint64Var(&o.revision, "revision", 0, "Current revision from bunker data list")
	}
	if action == "put" {
		f.BoolVar(&o.artifact, "artifact", false, "Store as a file instead of a small value")
	}
	if action == "init" || action == "renew" {
		f.Int64Var(&o.days, "days", 0, "Storage lifetime in days (1 to 366)")
	}
	if action == "handoff" || storageConnector(action) {
		f.StringVar(&o.peer, "peer", "", "Peer ID (64 lowercase hex characters)")
	}
	if storageConnector(action) {
		f.StringVar(&o.binding, "binding", "", "Configured connector name")
	}
	if action == "secret-grant" {
		f.DurationVar(&o.duration, "for", 0, "Grant duration in whole seconds, up to 720h")
	}
	return cmd
}

func storageConnector(action string) bool {
	return action == "secret-grant" || action == "secret-use" || action == "secret-run"
}

var (
	storageItem  = regexp.MustCompile("^[A-Za-z0-9._-]{1,128}$")
	storageLabel = regexp.MustCompile("^[A-Za-z][A-Za-z0-9._-]{0,63}$")
)

func parseStorageID(raw string) []byte {
	if len(raw) != 64 || strings.ToLower(raw) != raw {
		return nil
	}
	id, err := hex.DecodeString(raw)
	if err != nil || [32]byte(id) == [32]byte{} {
		return nil
	}
	return id
}

func (o *storageOptions) request(action string, args []string) (*pb.PrivateStorageRequest, error) {
	q := &pb.PrivateStorageRequest{Action: action, Owner: parseStorageID(o.owner), Node: o.peer, Binding: o.binding, File: o.file, Revision: o.revision, IsFile: o.artifact}
	if !records.ValidIssuer(q.Owner) {
		return nil, errors.New("supply the owner's public key as 64 lowercase hex characters with --owner")
	}
	if action == "discover" {
		return q, nil
	}
	if len(args) == 0 {
		return nil, errArguments
	}
	q.Agent = parseStorageID(args[0])
	if q.Agent == nil {
		return nil, errors.New("use the full agent ID from bunker data discover or the deployment")
	}
	if len(args) > 1 {
		q.Name = args[1]
		if q.Name == "." || q.Name == ".." || !storageItem.MatchString(q.Name) || strings.HasPrefix(action, "secret-") && !storageLabel.MatchString(q.Name) {
			return nil, errors.New("use a short name with letters, digits, dot, dash or underscore. Secret names must start with a letter")
		}
	}
	switch action {
	case "put", "get", "export", "secret-set", "run", "secret-run":
		if len(q.File) > 4096 || strings.ContainsRune(q.File, 0) || !filepath.IsAbs(q.File) || q.File != filepath.Clean(q.File) || q.File == "/" {
			return nil, errors.New("supply an absolute path in a private folder")
		}
	}
	switch action {
	case "put", "run", "delete", "renew", "handoff", "recover", "erase":
		if q.Revision == 0 {
			return nil, errors.New("supply the current --revision from bunker data list")
		}
	}
	switch action {
	case "run", "secret-run":
		q.Component = parseStorageID(o.digest)
		if q.Component == nil {
			return nil, errors.New("supply the expected WASM digest as 64 lowercase hex characters with --sha256")
		}
	case "init", "renew":
		if o.days < 1 || o.days > 366 {
			return nil, errors.New("set --days between 1 and 366")
		}
		q.Seconds = o.days * 86400
	case "secret-grant":
		if o.duration < time.Second || o.duration%time.Second != 0 || o.duration > 30*24*time.Hour {
			return nil, errors.New("set --for to a whole number of seconds between 1s and 720h")
		}
		q.Seconds = int64(o.duration / time.Second)
	}
	if (action == "handoff" || storageConnector(action)) && parseStorageID(o.peer) == nil {
		return nil, errors.New("supply --peer with 64 lowercase hex characters")
	}
	if action == "secret-run" && !policy.ValidBinding(o.binding) {
		return nil, errors.New("use a WASM --binding of 1–63 lowercase letters, digits or hyphens starting with a letter")
	}
	if storageConnector(action) && !storageLabel.MatchString(o.binding) {
		return nil, errors.New("supply --binding with a connector name")
	}
	return q, nil
}

func storageWarning(q *pb.PrivateStorageRequest) string {
	switch q.Action {
	case "run":
		return fmt.Sprintf("Allow one local run of WASM SHA-256 %x to read and replace only %s at revision %d. A missing value starts empty. The program receives no secret and its reply is never printed.", q.Component, q.Name, q.Revision)
	case "secret-run":
		return fmt.Sprintf("Allow one local run of WASM SHA-256 %x to request one call to %s on peer %s using the existing grant for %s. The program receives no secret and its reply is never printed.", q.Component, q.Binding, q.Node, q.Name)
	case "erase":
		return "Erasing this agent's replicated store is permanent. Export any data you need first."
	case "delete":
		return "This removes the stored item " + q.Name + "."
	case "handoff":
		return "This transfers write access to peer " + q.Node + "."
	case "recover":
		return "This device will take write access away from the previous writer."
	case "secret-set":
		return "This replaces any existing secret named " + q.Name + " and withdraws its grant."
	case "secret-remove":
		return "This removes " + q.Name + " and its grant from this device."
	case "secret-revoke":
		return "This withdraws the current grant for " + q.Name + "."
	case "secret-grant":
		return fmt.Sprintf("This authorizes connector %s on peer %s to use %s for %s.", q.Binding, q.Node, q.Name, time.Duration(q.Seconds)*time.Second)
	case "secret-use":
		return fmt.Sprintf("This uses %s with connector %s on peer %s.", q.Name, q.Binding, q.Node)
	case "put":
		return "This replaces any stored item named " + q.Name + "."
	case "get", "export":
		return "The destination will contain decrypted data."
	}
	return ""
}

func (p *product) runStorage(cmd *cobra.Command, vault string, q *pb.PrivateStorageRequest) error {
	if q.Action != "discover" {
		if warning := storageWarning(q); warning != "" {
			// A redirected stderr must not hide a destructive operation or grant.
			terminal, _, err := storageTerminal(cmd)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintln(terminal, warning); err != nil {
				return errOutput
			}
		}
		access, err := storageAuthority(cmd, vault, [32]byte(q.Owner), [32]byte(q.Agent))
		if err != nil {
			return err
		}
		defer access.Clear()
		q.Seed, q.Data, q.Local, q.Certificate = access.Seed[:], access.Data[:], access.Local[:], access.Certificate
	}
	// Use the storage RPC's transfer deadline. Do not retry a mutation
	// automatically. A timeout can follow a committed revision.
	ctx := cmd.Context()
	client, err := api.Dial(ctx, p.control().dir, "cli")
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errNodeOffline
	}
	defer client.Close()
	q.Header = client.Header("")
	if p.reviewBoot != 0 {
		status, e := client.GetStatus(ctx, &pb.StatusRequest{Header: client.Header("")})
		if e != nil || status.Generation != p.reviewBoot || q.Header.Profile != p.reviewProfile {
			return errNodeOffline
		}
	}
	reply, err := client.PrivateStorage(ctx, q)
	if err != nil {
		return storageRPCError(err)
	}
	if reply == nil || reply.RequestId != q.Header.RequestId {
		return errStorageReply
	}
	defer clear(reply.Result)
	return p.outputStorage(cmd, q.Action, reply.Result)
}

// Never expose daemon descriptions, which can include private paths or
// connector details. Storage and agent lifecycle errors use different terms.
func storageRPCError(err error) error {
	switch status.Code(err) {
	case codes.Aborted:
		return errors.New("storage changed or another write is pending. Check the revision with bunker data list")
	case codes.NotFound:
		return errors.New("the store, item or local secret was not found. Check the agent ID and name")
	case codes.PermissionDenied, codes.Unauthenticated:
		return errors.New("storage access denied. Check the owner, current writer and any required connector grant")
	case codes.ResourceExhausted:
		return errors.New("storage is busy or at its limit. Check the item size and available space")
	case codes.InvalidArgument, codes.FailedPrecondition:
		if status.Convert(err).Message() == "storage worker unavailable" {
			return errors.New("local storage worker unavailable. Check the pinned worker, sandbox and node.toml job, memory and disk limits")
		}
		return errors.New("storage checks failed. Check the request, private file permissions and destination")
	case codes.Unavailable:
		return errors.New("the node or storage quorum is unavailable. Check connectivity and the current revision before retrying")
	case codes.Unimplemented:
		return errors.New("this node does not have private storage enabled. Check the daemon version and storage configuration")
	case codes.DeadlineExceeded:
		return errors.New("storage timed out. Check the result before retrying")
	case codes.Canceled:
		return context.Canceled
	}
	return controlError(err)
}

var errStorageReply = errors.New("the node returned an invalid storage result")

// Only this closed set of public metadata reaches a terminal or a script.
// In particular no future connector response or value field is forwarded.
type storageReport struct {
	Revision uint64   `json:"revision,omitempty"`
	Writer   string   `json:"writer,omitempty"`
	Device   string   `json:"device,omitempty"`
	Expires  int64    `json:"expires,omitempty"`
	Warning  string   `json:"warning,omitempty"`
	Bytes    int64    `json:"bytes,omitempty"`
	Agents   []string `json:"agents,omitempty"`
	Items    []struct {
		Name     string `json:"name"`
		Size     int64  `json:"bytes"`
		Artifact bool   `json:"artifact"`
	} `json:"items,omitempty"`
	Secrets []struct {
		Name    string `json:"name"`
		Node    string `json:"node,omitempty"`
		Binding string `json:"binding,omitempty"`
		Until   int64  `json:"until,omitempty"`
		Active  bool   `json:"active"`
	} `json:"secrets,omitempty"`
}

func (r *storageReport) valid(action string) bool {
	if r == nil || r.Bytes < 0 || r.Expires < 0 || r.Device != "" && parseStorageID(r.Device) == nil || r.Writer != "" && parseStorageID(r.Writer) == nil {
		return false
	}
	switch r.Warning {
	case "", "expired, retained for 30 days from expiry", "expires within one day", "expires within seven days":
	default:
		return false
	}
	if strings.HasPrefix(action, "secret-") {
		if r.Revision != 0 || len(r.Items) > 0 || r.Device != "" || r.Writer != "" || r.Expires != 0 || r.Bytes != 0 || r.Warning != "" || len(r.Agents) > 0 || len(r.Secrets) > 0 && action != "secret-list" {
			return false
		}
		for _, s := range r.Secrets {
			if !storageLabel.MatchString(s.Name) {
				return false
			}
			if s.Node != "" || s.Binding != "" || s.Until != 0 || s.Active {
				if parseStorageID(s.Node) == nil || !storageLabel.MatchString(s.Binding) || s.Until <= 0 {
					return false
				}
			}
		}
		return true
	}
	if len(r.Secrets) != 0 {
		return false
	}
	if action == "discover" {
		for _, id := range r.Agents {
			if parseStorageID(id) == nil {
				return false
			}
		}
		return r.Device != "" && r.Revision == 0 && r.Writer == "" && len(r.Items) == 0
	}
	if len(r.Agents) != 0 || r.Revision == 0 {
		return false
	}
	for _, item := range r.Items {
		if item.Size < 0 || !storageItem.MatchString(item.Name) || item.Name == "." || item.Name == ".." {
			return false
		}
	}
	return true
}

func (p *product) outputStorage(cmd *cobra.Command, action string, raw []byte) error {
	var output *storageReport
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if !json.Valid(raw) || d.Decode(&output) != nil || !output.valid(action) {
		return errStorageReply
	}
	if !p.json && strings.HasPrefix(action, "secret-") && len(output.Secrets) == 0 {
		label := "Done."
		if action == "secret-list" {
			label = "No local secrets for this agent."
		}
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), label); err != nil {
			return errOutput
		}
		return nil
	}
	return p.emit(cmd, output)
}
