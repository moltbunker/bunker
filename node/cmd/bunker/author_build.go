//go:build darwin || linux

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"time"

	"bunker.local/node/internal/build"
	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/identity/workload"
	"bunker.local/node/internal/policy"
	"github.com/spf13/cobra"
)

var (
	errBuildPins     = errors.New("expected public source consent, local files and independent build pins")
	errBuildReview   = errors.New("build review rejected, check the frozen source, pins and validity window")
	errBuildApproval = errors.New("expected a matching, unexpired owner approval on the dedicated input pipe")
)

type buildOptions struct {
	public                                                      bool
	afterVerify                                                 func(*cobra.Command, *build.VerifiedPaper) error
	template, cache, index, lib                                 string
	owner, audience, builder, image, toolchain, packer, harness string
	generation, previous, lifetime                              string
	agent, author, review, head                                 string
}

type buildClock struct{}

func (buildClock) Now() time.Time { return time.Now() }

var platformBuildCommands []func() *cobra.Command

func addBuild(root *cobra.Command) {
	for _, command := range platformBuildCommands {
		root.AddCommand(command())
	}
	for _, spec := range []struct {
		use, short string
		count      int
	}{
		{"author-build MANIFEST", "Propose a public paper-index build using an ephemeral session key", 1},
		{"review-build MANIFEST REQUEST", "Reconstruct the unsigned public build request for owner review", 2},
		{"verify-build MANIFEST PROPOSAL", "Verify a public build proposal and both owner signatures offline", 2},
	} {
		root.AddCommand(newBuildCommand(spec.use, spec.short, spec.count, nil))
	}
}

// Local controller actions receive only a verified packet. The offline
// commands install no action and never open the controller profile.
func newBuildCommand(use, short string, count int, afterVerify func(*cobra.Command, *build.VerifiedPaper) error) *cobra.Command {
	o := &buildOptions{afterVerify: afterVerify}
	cmd := &cobra.Command{Use: use, Short: short, Args: func(_ *cobra.Command, args []string) error {
		if len(args) != count {
			return errBuildPins
		}
		for _, arg := range args {
			if arg == "" || arg == "-" {
				return errBuildPins
			}
		}
		return nil
	}, RunE: o.run}
	cmd.Long = short + ". Use only local regular files and independently trusted lowercase hex pins."
	if afterVerify == nil {
		cmd.Long += " The command never initializes policy, reserves an attempt, compiles or deploys."
	}
	if cmd.Name() == "review-build" {
		cmd.Long += " Check the two operations and previous policy checkpoint independently. Supply this reviewed digest to the owner signer. The signer does not track the latest build head."
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return errBuildPins })
	cmd.Flags().BoolFunc("public-source", "Consent to public use of the two reviewed source files (required)", func(raw string) error {
		if raw != "true" || o.public {
			return errBuildPins
		}
		o.public = true
		return nil
	})
	bindUniqueString(cmd, "template-root", "Absolute reviewed Bunker template root", &o.template)
	bindUniqueString(cmd, "cache", "Absolute directory of locked crate archives", &o.cache)
	bindUniqueString(cmd, "index", "Local public index.rs file", &o.index)
	bindUniqueString(cmd, "lib", "Local public lib.rs file", &o.lib)
	bindUniqueString(cmd, "owner", "Owner public key", &o.owner)
	bindUniqueString(cmd, "audience", "Controller peer public key", &o.audience)
	bindUniqueString(cmd, "builder", "Dedicated builder public key", &o.builder)
	bindUniqueString(cmd, "image", "Boot image digest", &o.image)
	bindUniqueString(cmd, "toolchain", "Compiler and sysroot digest", &o.toolchain)
	bindUniqueString(cmd, "packer", "Component packer digest", &o.packer)
	bindUniqueString(cmd, "harness", "Test harness digest", &o.harness)
	bindUniqueString(cmd, "generation", "Proposed policy generation (default 1)", &o.generation)
	bindUniqueString(cmd, "previous", "Trusted previous head digest for generation 2 and later", &o.previous)
	if cmd.Name() == "author-build" {
		cmd.Long += " Authenticate the generated agent ID and public key through the local session. Independently run review-build before signing. Send one lowercase approval hex line and close the dedicated anonymous input pipe. The session signs both the candidate and the rebuild. Keep owner credentials outside this process."
		bindUniqueString(cmd, "lifetime", "Approval lifetime in whole seconds (1 to 3600, default 600)", &o.lifetime)
	} else {
		bindUniqueString(cmd, "agent", "Authenticated agent ID", &o.agent)
		bindUniqueString(cmd, "author", "Authenticated author public key", &o.author)
		if cmd.Name() == "verify-build" || afterVerify != nil {
			bindUniqueString(cmd, "review", "Independently reviewed request SHA-256", &o.review)
			bindUniqueString(cmd, "head", "Independently accepted policy head SHA-256", &o.head)
		}
	}
	return cmd
}

func validBuildRoot(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/"
}

func (o *buildOptions) run(cmd *cobra.Command, args []string) error {
	var env build.Environment
	var pins build.PaperPins
	if !o.public || !validBuildRoot(o.template) || !validBuildRoot(o.cache) || o.index == "" || o.lib == "" || o.index == "-" || o.lib == "-" ||
		!decodePin(o.owner, (*[32]byte)(&pins.Owner)) || !decodePin(o.audience, (*[32]byte)(&pins.Audience)) ||
		!decodePin(o.builder, (*[32]byte)(&env.Builder)) || !decodePin(o.image, (*[32]byte)(&env.Image)) ||
		!decodePin(o.toolchain, (*[32]byte)(&env.Toolchain)) || !decodePin(o.packer, (*[32]byte)(&env.Packer)) ||
		!decodePin(o.harness, (*[32]byte)(&env.Harness)) {
		return errBuildPins
	}
	pins.Generation = 1
	if o.generation != "" {
		n, ok := decimalCounter(o.generation)
		if !ok || n == 0 || n > math.MaxInt64 {
			return errBuildPins
		}
		pins.Generation = n
	}
	if pins.Generation == 1 && o.previous != "" || pins.Generation > 1 && !decodePin(o.previous, (*[32]byte)(&pins.Previous)) {
		return errBuildPins
	}
	if cmd.Name() != "author-build" && (!decodePin(o.agent, (*[32]byte)(&pins.Author.ID)) || !decodePin(o.author, (*[32]byte)(&pins.Author.Key))) {
		return errBuildPins
	}

	var review, head policy.Digest
	packet := cmd.Name() == "verify-build" || o.afterVerify != nil
	if packet && (!decodePin(o.review, (*[32]byte)(&review)) || !decodePin(o.head, (*[32]byte)(&head))) {
		return errBuildPins
	}
	seconds := uint64(600)
	if o.lifetime != "" {
		n, ok := decimalCounter(o.lifetime)
		if !ok || n == 0 || n > 3600 {
			return errBuildPins
		}
		seconds = n
	}
	plan, err := readPlan(cmd, args[0], false)
	if err != nil {
		return errInput
	}
	index, err := readInput(cmd, o.index, 256<<10)
	if err != nil || len(index) == 0 {
		return errInput
	}
	lib, err := readInput(cmd, o.lib, 256<<10)
	if err != nil || len(lib) == 0 {
		return errInput
	}
	snapshot, err := build.FreezePaper(cmd.Context(), plan, env, o.template, o.cache, index, lib)
	if err != nil {
		return errors.New("cannot freeze the public build, check the manifest, template, source and locked archive cache")
	}
	if cmd.Name() == "author-build" {
		return o.authorRequest(cmd, snapshot, pins, seconds)
	}
	limit := build.MaxPaperRequest
	if packet {
		limit = build.MaxPaperPacket
	}
	input, err := readInput(cmd, args[1], 2*limit+1)
	if err != nil {
		return errInput
	}
	raw, err := identity.DecodeApproval(input)
	if err != nil {
		return errInput
	}
	if cmd.Name() == "review-build" {
		r, err := snapshot.ReviewPaper(pins, raw, time.Now())
		if err != nil {
			return errBuildReview
		}
		return showBuildReview(cmd, snapshot.Preview(), pins, r)
	}
	verified, err := snapshot.VerifyPaper(cmd.Context(), pins, review, head, raw, buildClock{})
	if err != nil {
		return errBuildReview
	}
	if o.afterVerify != nil {
		return o.afterVerify(cmd, verified)
	}
	return writeBuildOutput(cmd, struct {
		Verified bool   `json:"signature_verified"`
		Proposal string `json:"proposal_sha256"`
		Review   string `json:"review_sha256"`
		Head     string `json:"head_sha256"`
	}{true, fmt.Sprintf("%x", sha256.Sum256(raw)), o.review, o.head})
}

func (o buildOptions) authorRequest(cmd *cobra.Command, snapshot *build.Snapshot, pins build.PaperPins, seconds uint64) error {
	if !validApprovalPipe(cmd.InOrStdin()) {
		return errBuildApproval
	}
	if _, err := rand.Read(pins.Author.ID[:]); err != nil {
		return errInput
	}
	agent, err := workload.NewAgent(snapshot.Preview().Network, pins.Author.ID)
	if err != nil {
		return errInput
	}
	defer agent.Close()
	pins.Author.Key = policy.Key(agent.Public())
	now := time.Now()
	deadline := time.Unix(now.Unix()+int64(seconds), 0)
	ctx, cancel := context.WithTimeout(cmd.Context(), deadline.Sub(now))
	defer cancel()
	r, err := snapshot.NewPaperReview(pins, now.Unix(), deadline.Unix(), now)
	if err != nil {
		return errBuildReview
	}
	if err := showBuildReview(cmd, snapshot.Preview(), pins, r); err != nil {
		return errOutput
	}
	approval, err := readBuildApproval(ctx, cmd.InOrStdin())
	if err != nil {
		return errBuildApproval
	}
	defer clear(approval)
	packet, err := r.Propose(ctx, agent, approval, buildClock{})
	if err != nil {
		return errBuildApproval
	}
	if err := agent.Close(); err != nil {
		return errBuildApproval
	}
	return writeBuildOutput(cmd, struct {
		Proposal string `json:"proposal_hex"`
		Digest   string `json:"proposal_sha256"`
	}{hex.EncodeToString(packet), fmt.Sprintf("%x", sha256.Sum256(packet))})
}

func showBuildReview(cmd *cobra.Command, p build.Preview, pins build.PaperPins, r *build.PaperReview) error {
	start, end := r.Window()
	env := p.Environment
	return writeBuildOutput(cmd, struct {
		Request     string `json:"request_hex"`
		Review      string `json:"review_sha256"`
		Head        string `json:"head_sha256"`
		Agent       string `json:"agent_id"`
		Author      string `json:"author_public"`
		Owner       string `json:"owner_public"`
		Audience    string `json:"audience_public"`
		Builder     string `json:"builder_public"`
		Network     string `json:"network"`
		Generation  string `json:"generation"`
		Previous    string `json:"previous_head"`
		Start       int64  `json:"not_before_s"`
		End         int64  `json:"expires_s"`
		Plan        string `json:"plan_sha256"`
		Revision    string `json:"revision_sha256"`
		Resource    string `json:"resource_sha256"`
		Destination string `json:"destination_sha256"`
		Image       string `json:"image_sha256"`
		Toolchain   string `json:"toolchain_sha256"`
		Packer      string `json:"packer_sha256"`
		Harness     string `json:"harness_sha256"`
		Input       uint32 `json:"input_bytes"`
		Candidate   string `json:"candidate_operation"`
		Rebuild     string `json:"rebuild_operation"`
		Limit       uint32 `json:"max_builds_per_revision"`
		CPUs        uint32 `json:"cpus_per_build"`
		Memory      uint64 `json:"memory_bytes_per_build"`
		Scratch     uint64 `json:"scratch_bytes_per_build"`
		Output      uint32 `json:"output_bytes_per_build"`
		Wall        uint32 `json:"wall_seconds_per_build"`
	}{
		Request: hex.EncodeToString(r.Request()), Review: buildHex(r.Digest()), Head: buildHex(r.Head()),
		Agent: buildHex(pins.Author.ID), Author: buildHex(pins.Author.Key), Owner: buildHex(pins.Owner),
		Audience: buildHex(pins.Audience), Builder: buildHex(env.Builder), Network: p.Network,
		Generation: fmt.Sprint(pins.Generation), Previous: buildHex(pins.Previous), Start: start, End: end,
		Plan: buildHex(p.Plan), Revision: buildHex(p.Revision), Resource: buildHex(p.Binding.Scope.Resource),
		Destination: buildHex(p.Binding.Scope.Destination), Image: buildHex(env.Image), Toolchain: buildHex(env.Toolchain),
		Packer: buildHex(env.Packer), Harness: buildHex(env.Harness), Input: p.Binding.Maximum.InputBytes,
		Candidate: buildHex(r.Operation()), Rebuild: buildHex(r.RebuildOperation()), Limit: p.Limit, CPUs: p.Budget.CPUs,
		Memory: p.Budget.MemoryBytes, Scratch: p.Budget.ScratchBytes, Output: p.Budget.OutputBytes, Wall: p.Budget.WallSeconds,
	})
}
func buildHex(value [32]byte) string { return hex.EncodeToString(value[:]) }

func writeBuildOutput(cmd *cobra.Command, v any) error {
	if err := json.NewEncoder(cmd.OutOrStdout()).Encode(v); err != nil {
		return errOutput
	}
	return nil
}
