package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/sitebuild"
	"bunker.local/node/internal/wasmapp"
	"github.com/spf13/cobra"
)

type linuxBuild struct {
	agentDeployment
	test    wasmapp.Receipt
	program []byte
}

var errLinuxBuild = errors.New("use a finished public WASM build with agent.wasm and receipt.json. For a source project, supply its finished build with --build")

// Snapshot an unpinned local input using the same file restrictions as the
// daemon. Authenticate the returned bytes separately before trusting them.
func linuxBuildFile(ctx context.Context, path string, limit int64) ([]byte, error) {
	f, err := privatefs.OpenFile(path)
	if err != nil {
		return nil, errLinuxBuild
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return nil, errLinuxBuild
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) != info.Size() {
		return nil, errLinuxBuild
	}
	return vmimage.ReadPinned(ctx, path, sha256.Sum256(raw), limit)
}

// A receipt describes a test. It is not a trusted signature or proof of a
// compiler run here. Verify both public files, then send only their pins to
// the daemon, which opens and measures the files again for the release.
func (b *linuxBuild) inspect(ctx context.Context, folder, input, componentPin, receiptPin string) error {
	if folder == "" || len(input) > 1024 {
		return errLinuxBuild
	}
	dir, err := filepath.Abs(folder)
	if err != nil {
		return errLinuxBuild
	}
	raw, err := linuxBuildFile(ctx, filepath.Join(dir, "receipt.json"), wasmapp.MaxReceiptBytes)
	if err != nil {
		return errLinuxBuild
	}
	b.receipt = sha256.Sum256(raw)
	if receiptPin != "" && receiptPin != buildHex(b.receipt) {
		return errors.New("receipt.json differs from --receipt-sha256")
	}
	b.test, err = wasmapp.ParseReceipt(raw)
	if err != nil {
		return errLinuxBuild
	}
	if componentPin != "" && componentPin != b.test.Component {
		return errors.New("the build differs from --sha256")
	}
	b.build, b.input = dir, []byte(input)
	if b.test.Input != buildHex(sha256.Sum256(b.input)) {
		return errors.New("pass the same public test input as the build with --input")
	}
	b.component, _ = wasmapp.Digest(b.test.Component)
	b.program, err = vmimage.ReadPinned(ctx, filepath.Join(dir, "agent.wasm"), b.component, artifacts.MaxSize)
	if err != nil || !bytes.HasPrefix(b.program, []byte("\x00asm\x0d\x00\x01\x00")) {
		return errLinuxBuild
	}
	if b.test.Profile == sitebuild.Profile {
		if _, err := sitebuild.Inspect(ctx, b.test, b.program); err != nil {
			return errLinuxBuild
		}
	}
	b.size = len(b.program)
	return nil
}

// The manifest consists of two closed objects. Accept edited whitespace
// and field order but reject duplicate keys, case aliases and nulls before
// a project can choose a public input on the owner's behalf.
func linuxProjectFields(raw []byte, fields map[string]*string, test *json.RawMessage) bool {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if first, _ := d.Token(); first != json.Delim('{') {
		return false
	}
	for d.More() {
		key, _ := d.Token()
		if key == "test" && test != nil {
			if d.Decode(test) != nil {
				return false
			}
			test = nil
			continue
		}
		name, ok := key.(string)
		dst := fields[name]
		if !ok || dst == nil {
			return false
		}
		value, _ := d.Token()
		s, ok := value.(string)
		if !ok || strings.ContainsRune(s, utf8.RuneError) {
			return false
		}
		*dst = s
		delete(fields, name)
	}
	delete(fields, "name") // Optional. The folder name is the fallback.
	return len(fields) == 0 && test == nil
}

// These are the recipe identifiers of the isolated Mac builder. Linux
// checks the reviewed receipt and source without executing either.
var linuxProjectRecipes = map[string]string{
	"c": "local-c-v1", "rust": "local-rust-v1", "typescript": "local-ts-v1",
	"javascript": "local-js-v1", "python": "local-python-v1", "go": "local-tinygo-v1",
}

func (b *linuxBuild) inspectProject(ctx context.Context, folder, build, input string, supplied bool, componentPin, receiptPin string) error {
	if componentPin == "" || receiptPin == "" {
		return errors.New("a source project needs independently reviewed --sha256 and --receipt-sha256 values for its finished build")
	}
	dir, err := filepath.Abs(folder)
	if err != nil || folder == "" {
		return errors.New("choose the folder containing bunker.json")
	}
	var pr project
	var test json.RawMessage
	raw, err := linuxBuildFile(ctx, filepath.Join(dir, projectFile), 64<<10)
	if err != nil || !linuxProjectFields(raw, map[string]*string{"language": &pr.Language, "name": &pr.Name, "source": &pr.Source}, &test) ||
		!linuxProjectFields(test, map[string]*string{"route": &pr.Test.Route, "input": &pr.Test.Input, "reply": &pr.Test.Reply}, nil) ||
		rpc.CheckProjectBuildReply(&pb.ProjectBuildReply{Directory: dir, Name: pr.Name, Input: pr.Test.Input}) != nil ||
		rpc.ProjectSource(pr.Language) == "" || pr.Source == "" || pr.Source != filepath.Base(pr.Source) ||
		strings.HasPrefix(pr.Source, ".") || strings.ContainsAny(pr.Source, "\x00\r\n") || len(pr.Test.Reply) > 64<<10 {
		return errors.New("check bunker.json, its language, source filename and public test")
	}
	if supplied && input != pr.Test.Input {
		return errors.New("--input differs from the public test in bunker.json")
	}
	if err := b.inspect(ctx, build, pr.Test.Input, componentPin, receiptPin); err != nil {
		return err
	}
	if b.test.Profile != linuxProjectRecipes[pr.Language] || b.test.Route != pr.Test.Route ||
		b.test.Expected != buildHex(sha256.Sum256([]byte(pr.Test.Reply))) {
		return errors.New("the reviewed receipt does not match the project language, route or expected reply")
	}
	pin, _ := wasmapp.Digest(b.test.Source)
	source, err := vmimage.ReadPinned(ctx, filepath.Join(dir, pr.Source), pin, 64<<10)
	if err != nil || !utf8.Valid(source) || bytes.IndexByte(source, 0) >= 0 {
		return errors.New("the project source is unavailable or differs from the reviewed build")
	}
	if b.name == "" {
		b.name = pr.Name
		if b.name == "" {
			b.name = strings.ToLower(filepath.Base(dir))
		}
	}
	return nil
}

func (b linuxBuild) verify(draft *pb.PreparedAgent, now time.Time) error {
	r, err := reviewPublicDraft(b.agentDeployment, draft, now)
	pin := sha256.Sum256(draft.GetReleasePayload())
	if err != nil || len(r.Routes) != 1 || r.Routes[0] != b.test.Route || buildHex(r.Expected) != b.test.Expected ||
		r.CheckContent(b.program) != nil || draft.Agent.Name != b.name || !bytes.Equal(pin[:], draft.Agent.Release) {
		return errAgentState
	}
	return nil
}

func linuxDeployCommand(p *product) *cobra.Command {
	return linuxDeploy(p, false)
}

func linuxDeploy(p *product, website bool) *cobra.Command {
	var b linuxBuild
	var vault, input, tier, owner, component, receipt, build string
	var days, minutes uint32
	var plan, prepare, here bool
	cmd := &cobra.Command{
		Use: "deploy FOLDER", Args: cobra.ExactArgs(1), GroupID: groupAgents,
		Short: "Deploy a prebuilt public WASM agent on three clones",
		Long:  "Checks agent.wasm and its receipt.json against the public test input. To compare a project with an independently reviewed build, pass --build and both digests. Linux never runs the source or verifies the compiler's origin. With --nodes the providers receive the program and test input. Release and activation each need the owner's passphrase in the terminal. Paid nodes require separate funding before resume.",
		Example: "bunker deploy ./build --input xyz --plan\tCheck a finished build and preview its terms\n" +
			"bunker deploy ./prover --build ./build --sha256 COMPONENT --receipt-sha256 RECEIPT --plan\tCompare a project with its reviewed build\n" +
			"bunker deploy ./build --input xyz --name shift\tSign the release, start three clones and sign activation\n" +
			"bunker deploy ./build --input xyz --nodes --days 31 --prepare-only\tReserve a draft for separate payment and signing",
	}
	if !website {
		bindUniqueString(cmd, "build", "Finished build to compare with the selected source project", &build)
	}
	bindUniqueString(cmd, "name", "Agent name (defaults to the project or folder name)", &b.name)
	bindUniqueString(cmd, "request-id", "Stable request ID for retrying the same preparation", &b.request)
	bindUniqueString(cmd, "owner", "Trusted owner public key in lowercase hex, for noninteractive preparation", &owner)
	bindUniqueString(cmd, "sha256", "Expected SHA-256 of agent.wasm", &component)
	bindUniqueString(cmd, "receipt-sha256", "Expected SHA-256 of receipt.json", &receipt)
	if website {
		input = sitebuild.Probe
	} else {
		cmd.Flags().StringVar(&input, "input", "", "Exact public test input, up to 1024 bytes")
	}
	cmd.Flags().StringVar(&tier, "tier", "", "Memory per clone, minimal, standard or performance")
	cmd.Flags().Uint32Var(&days, "days", 0, "Signed release duration in days, up to 366")
	cmd.Flags().Uint32Var(&minutes, "minutes", 0, "Signed release duration in minutes")
	cmd.Flags().BoolVar(&plan, "plan", false, "Preview the build and terms without creating a draft")
	cmd.Flags().BoolVar(&prepare, "prepare-only", false, "Save an unsigned release to review with bunker resume")
	cmd.Flags().BoolVar(&here, "here", false, "Run the clones on this computer (default)")
	cmd.Flags().BoolVar(&b.nodes, "nodes", false, "Place the clones and spares on the daemon's hosting nodes")
	cmd.Flags().StringVar(&vault, "vault", linuxDefaultVault(), "Encrypted owner.vault in its own private folder")
	cmd.MarkFlagsMutuallyExclusive("days", "minutes")
	cmd.MarkFlagsMutuallyExclusive("here", "nodes")
	cmd.MarkFlagsMutuallyExclusive("plan", "prepare-only")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		q, err := deploymentOptions(cmd, "deploy", tier, days, minutes)
		if err != nil {
			return err
		}
		if owner != "" && (!decodePin(owner, &b.owner) || !records.ValidIssuer(b.owner[:])) {
			return errors.New("supply the owner's public key in lowercase hex")
		}
		ctx := cmd.Context()
		if build != "" {
			err = b.inspectProject(ctx, args[0], build, input, cmd.Flags().Changed("input"), component, receipt)
		} else {
			err = b.inspect(ctx, args[0], input, component, receipt)
		}
		if err != nil {
			return err
		}
		if website && b.test.Profile != sitebuild.Profile {
			return errSitePackage
		}
		if b.name == "" {
			b.name = strings.ToLower(filepath.Base(b.build))
		}
		if !rpc.ValidAgentName(b.name) || b.request != "" && !rpc.ValidRequestID(b.request) {
			return errors.New("choose a lowercase --name and a valid --request-id")
		}
		c := p.control()
		if err := c.ensure(ctx); err != nil {
			return err
		}
		terms, err := c.deploymentTerms(ctx, q)
		if err != nil {
			return err
		}
		if terms.LocalEvm && !b.nodes {
			return errors.New("this payment profile requires --nodes")
		}
		hours := hostingHours(terms)
		cost, err := hostingCost(terms, hours)
		if err != nil {
			return err
		}
		b.seconds, b.memory = terms.Seconds, terms.MemoryBytes
		if plan && p.json {
			preview := map[string]any{
				"name": b.name, "component_sha256": buildHex(b.component), "receipt_sha256": buildHex(b.receipt), "program_bytes": b.size,
				"tier": terms.Tier, "memory_bytes": b.memory, "minutes": b.seconds / 60, "runtime_seconds": b.seconds, "route": b.test.Route,
				"clones": 3, "nodes": b.nodes, "deployed": false, "local_evm": terms.LocalEvm, "hosting": cost,
				"hosting_hours": hours, "price_per_slot_wei": terms.PricePerSlotWei, "sponsored": terms.Sponsored,
			}
			if build != "" {
				preview["source_sha256"], preview["recipe"] = b.test.Source, b.test.Profile
			}
			return p.emit(cmd, preview)
		}
		placement := "this computer"
		if b.nodes {
			placement = "hosting nodes"
		}
		summary := fmt.Sprintf("%s · %s · %d bytes\nComponent SHA-256 %x\nReceipt SHA-256 %x\n3 clones on %s · %s · %d bytes each · %s\n%s",
			b.name, b.test.Route, b.size, b.component, b.receipt, placement, terms.Tier, b.memory, span(time.Duration(b.seconds)*time.Second), cost)
		if build != "" {
			summary += fmt.Sprintf("\nProject matches the reviewed %s receipt. Check the compiler's origin separately.\nSource SHA-256 %s", b.test.Profile, b.test.Source)
		}
		if plan {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), summary+"\nNothing was deployed.")
			return err
		}
		p.say(cmd, summary)
		if b.request == "" {
			// A retry supplies the original ID. A new deployment must not
			// silently make an existing name ambiguous for ask and retire.
			agents, err := c.list(ctx)
			if err != nil {
				return err
			}
			for _, a := range agents {
				if a.Name == b.name && a.State != pb.Agent_STATE_EXPIRED {
					return fmt.Errorf("an agent called %s already exists. Choose another --name or run bunker resume %x", b.name, a.Id)
				}
			}
			b.request = rand.Text()
		}
		if owner == "" {
			key, err := linuxOwnerKey(cmd, vault, "public-key")
			if err != nil {
				return err
			}
			b.owner = [32]byte(key)
		}
		p.say(cmd, "Request ID "+b.request)
		draft, err := c.prepare(ctx, b.agentDeployment)
		if err != nil {
			return err
		}
		if err := b.verify(draft, time.Now()); err != nil {
			return err
		}
		a := draft.Agent
		if a.SiteUrl != "" {
			p.say(cmd, "Assigned address "+a.SiteUrl+" · public access unverified")
		}
		p.say(cmd, fmt.Sprintf("Unsigned release %x\nContinue with bunker resume %x", a.Release, a.Id))
		if terms.LocalEvm {
			p.say(cmd, hostingHint(terms, fmt.Sprintf("%x", a.Id), fmt.Sprintf("%x", a.Release), hours))
		}
		if prepare || terms.LocalEvm {
			return linuxDeploymentResult(cmd, p, a)
		}
		return linuxFinish(cmd, p, a, vault)
	}
	return cmd
}

func linuxDeploymentResult(cmd *cobra.Command, p *product, a *pb.Agent) error {
	if p.json {
		return p.emit(cmd, viewAgents([]*pb.Agent{a}, time.Now())[0])
	}
	if a.State == pb.Agent_STATE_PREPARED {
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "Prepared %s · %x\nRelease SHA-256 %x\n", a.Name, a.Id, a.Release)
		return err
	}
	writeDetail(cmd.OutOrStdout(), p.look(cmd.OutOrStdout()), a, time.Now())
	return nil
}
