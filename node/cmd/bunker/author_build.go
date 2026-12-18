//go:build darwin || linux

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/manifest"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var (
	errBuildPins     = errors.New("expected public source consent, local files and independent build pins")
	errBuildReview   = errors.New("build review rejected, check the frozen source, pins and validity window")
	errBuildApproval = errors.New("expected a matching, unexpired owner approval on the dedicated input pipe")
)

type buildOptions struct {
	public                                                      bool
	maintenance                                                 func(*cobra.Command, *pb.PaperBuildPacket) error
	template, cache, index, lib                                 string
	owner, audience, builder, image, toolchain, packer, harness string
	generation, previous, lifetime                              string
	agent, author, review, head                                 string
}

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

// Stopped-profile actions use a separate endpoint. Only the daemon can
// verify the submitted packet and advance the controller checkpoint.
func newBuildCommand(use, short string, count int, maintenance func(*cobra.Command, *pb.PaperBuildPacket) error) *cobra.Command {
	o := &buildOptions{maintenance: maintenance}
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
	if maintenance == nil {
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
		cmd.Long += " Authenticate the generated agent ID and public key through the local session. Independently run review-build before signing. Send one lowercase approval hex line and close the dedicated anonymous input pipe. The session signs both the candidate and the rebuild. Keep owner credentials outside both the CLI and the daemon."
		bindUniqueString(cmd, "lifetime", "Approval lifetime in whole seconds (1 to 3600, default 600)", &o.lifetime)
	} else {
		bindUniqueString(cmd, "agent", "Authenticated agent ID", &o.agent)
		bindUniqueString(cmd, "author", "Authenticated author public key", &o.author)
		if cmd.Name() == "verify-build" || maintenance != nil {
			bindUniqueString(cmd, "review", "Independently reviewed request SHA-256", &o.review)
			bindUniqueString(cmd, "head", "Independently accepted policy head SHA-256", &o.head)
		}
	}
	return cmd
}

func validBuildRoot(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/"
}

func paperPin(value string) []byte {
	var pin [32]byte
	if !decodePin(value, &pin) {
		return nil
	}
	return pin[:]
}

func (o *buildOptions) run(cmd *cobra.Command, args []string) error {
	x := &pb.PaperSources{
		Public: o.public, TemplateRoot: o.template, Cache: o.cache, Owner: paperPin(o.owner), Audience: paperPin(o.audience), Builder: paperPin(o.builder),
		Image: paperPin(o.image), Toolchain: paperPin(o.toolchain), Packer: paperPin(o.packer), Harness: paperPin(o.harness), Generation: 1,
	}
	if !x.Public || !validBuildRoot(o.template) || !validBuildRoot(o.cache) || o.index == "" || o.lib == "" || o.index == "-" || o.lib == "-" ||
		x.Owner == nil || x.Audience == nil || x.Builder == nil || x.Image == nil || x.Toolchain == nil || x.Packer == nil || x.Harness == nil {
		return errBuildPins
	}
	if o.generation != "" {
		n, ok := decimalCounter(o.generation)
		if !ok || n == 0 || n > math.MaxInt64 {
			return errBuildPins
		}
		x.Generation = n
	}
	x.Previous = paperPin(o.previous)
	if x.Generation == 1 && o.previous != "" || x.Generation > 1 && x.Previous == nil {
		return errBuildPins
	}
	packet := &pb.PaperBuildPacket{Source: x, Agent: paperPin(o.agent), Author: paperPin(o.author), Review: paperPin(o.review), Head: paperPin(o.head)}
	author := cmd.Name() == "author-build"
	verify := cmd.Name() == "verify-build" || o.maintenance != nil
	if !author && (packet.Agent == nil || packet.Author == nil) || verify && (packet.Review == nil || packet.Head == nil) {
		return errBuildPins
	}
	seconds := uint32(600)
	if o.lifetime != "" {
		n, ok := decimalCounter(o.lifetime)
		if !ok || n == 0 || n > 3600 {
			return errBuildPins
		}
		seconds = uint32(n)
	}
	var err error
	x.Manifest, err = readInput(cmd, args[0], manifest.MaxBytes)
	if err != nil || len(x.Manifest) == 0 {
		return errInput
	}
	x.Index, err = readInput(cmd, o.index, 256<<10)
	if err != nil || len(x.Index) == 0 {
		return errInput
	}
	x.Lib, err = readInput(cmd, o.lib, 256<<10)
	if err != nil || len(x.Lib) == 0 || len(x.Index)+len(x.Lib) > 256<<10 {
		return errInput
	}
	if author {
		if !validApprovalPipe(cmd.InOrStdin()) {
			return errBuildApproval
		}
		return reviewPaper(cmd, &pb.ReviewPaperBuildRequest{Source: x, Lifetime: seconds})
	}
	limit := 512
	if verify {
		limit = 8192
	}
	input, err := readInput(cmd, args[1], 2*limit+1)
	if err != nil {
		return errInput
	}
	raw, err := identity.DecodeApproval(input)
	if err != nil {
		return errInput
	}
	if !verify {
		return reviewPaper(cmd, &pb.ReviewPaperBuildRequest{Source: x, Agent: packet.Agent, Author: packet.Author, Request: raw})
	}
	packet.Proposal = raw
	if o.maintenance != nil {
		return o.maintenance(cmd, packet)
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), 105*time.Second)
	defer cancel()
	client, err := paperClient(ctx, cmd)
	if err != nil {
		return err
	}
	defer client.Close()
	r, err := client.VerifyPaperBuild(ctx, &pb.VerifyPaperBuildRequest{Header: client.Header(""), Packet: packet})
	if err != nil {
		return buildReviewError(err)
	}
	return writeBuildOutput(cmd, struct {
		Verified bool   `json:"signature_verified"`
		Proposal string `json:"proposal_sha256"`
		Review   string `json:"review_sha256"`
		Head     string `json:"head_sha256"`
	}{true, hex.EncodeToString(r.ProposalSha256), hex.EncodeToString(r.Review), hex.EncodeToString(r.Head)})
}

func buildReviewError(err error) error {
	if status.Code(err) == codes.FailedPrecondition {
		return errors.New("cannot freeze the public build, check the manifest, template, source and locked archive cache")
	}
	return errBuildReview
}

func reviewPaper(cmd *cobra.Command, q *pb.ReviewPaperBuildRequest) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), 105*time.Second)
	defer cancel()
	client, err := paperClient(ctx, cmd)
	if err != nil {
		return err
	}
	defer client.Close()
	q.Header = client.Header("")
	r, err := client.ReviewPaperBuild(ctx, q)
	if err != nil {
		return buildReviewError(err)
	}
	if q.Lifetime == 0 {
		return showBuildReview(cmd, q.Source, r)
	}
	return finishPaperAuthor(cmd, client, q.Source, r)
}

// Read only from the dedicated anonymous approval pipe. The daemon owns
// the ephemeral signing key until completion, explicit cancellation or expiry.
func finishPaperAuthor(cmd *cobra.Command, client *api.Client, x *pb.PaperSources, r *pb.PaperBuildReview) error {
	ctx, cancel := context.WithDeadline(cmd.Context(), time.Unix(r.End, 0))
	defer cancel()
	answered := false
	defer func() {
		if !answered {
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer stop()
			_, _ = client.ProposePaperBuild(cleanup, &pb.ProposePaperBuildRequest{Header: client.Header(""), Review: r.Review, Cancel: true})
		}
	}()
	if err := showBuildReview(cmd, x, r); err != nil {
		return errOutput
	}
	approval, err := readBuildApproval(ctx, cmd.InOrStdin())
	if err != nil {
		return errBuildApproval
	}
	defer clear(approval)
	proposal, err := client.ProposePaperBuild(ctx, &pb.ProposePaperBuildRequest{Header: client.Header(""), Review: r.Review, Approval: approval})
	if err != nil {
		return errBuildApproval
	}
	answered = true
	return writeBuildOutput(cmd, struct {
		Proposal string `json:"proposal_hex"`
		Digest   string `json:"proposal_sha256"`
	}{hex.EncodeToString(proposal.Proposal), hex.EncodeToString(proposal.Digest)})
}

func showBuildReview(cmd *cobra.Command, x *pb.PaperSources, r *pb.PaperBuildReview) error {
	previous := x.Previous
	if len(previous) == 0 {
		previous = make([]byte, 32)
	}
	h := hex.EncodeToString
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
		Request: h(r.Request), Review: h(r.Review), Head: h(r.Head), Agent: h(r.Agent), Author: h(r.Author), Owner: h(x.Owner), Audience: h(x.Audience), Builder: h(x.Builder), Network: r.Network,
		Generation: fmt.Sprint(x.Generation), Previous: h(previous), Start: r.Start, End: r.End,
		Plan: h(r.Plan), Revision: h(r.Revision), Resource: h(r.Resource), Destination: h(r.Destination), Image: h(x.Image), Toolchain: h(x.Toolchain), Packer: h(x.Packer),
		Harness: h(x.Harness), Input: r.InputSize, Candidate: h(r.Candidate), Rebuild: h(r.Rebuild), Limit: r.Limit, CPUs: r.Cpus, Memory: r.Memory, Scratch: r.Scratch, Output: r.OutputSize, Wall: r.Wall,
	})
}
func buildHex(value [32]byte) string { return hex.EncodeToString(value[:]) }

func writeBuildOutput(cmd *cobra.Command, v any) error {
	if err := json.NewEncoder(cmd.OutOrStdout()).Encode(v); err != nil {
		return errOutput
	}
	return nil
}
