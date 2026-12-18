//go:build integration && darwin && arm64

package build

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/identity/workload"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
)

// Keep the interactive author alive while a separate reviewer reconstructs
// the request and the Rust vault issues its approval. Only the signer receives
// the disposable passphrase. A local daemon holds the ephemeral author key. No compiler or network participates.
func TestMacPaperBuildCLI(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Second)
	defer cancel()
	root, err := filepath.Abs("../../..")
	paperFixtureOK(t, err)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	paperFixtureOK(t, err)
	paperFixtureOK(t, os.Chmod(dir, 0700))
	cacheDir, err := filepath.Abs(cache(t))
	paperFixtureOK(t, err)
	cli := filepath.Join(root, ".build/bin/bunker-builder")
	node := testkit.PaperNode(t, filepath.Join(root, ".build/bin/bunkerd-builder"))
	vault := filepath.Join(dir, "owner.vault")
	signer := filepath.Join(root, "target/debug/bunker-authority")
	manifest := filepath.Join(root, "paper-index.yaml")
	pass := []byte(rand.Text() + "\n")
	defer clear(pass)
	noSecrets := func(data []byte) {
		t.Helper()
		if bytes.Contains(data, bytes.TrimSpace(pass)) || bytes.Contains(data, []byte(vault)) {
			t.Fatal("private signer input disclosed")
		}
	}
	command := func(ctx context.Context, exe string, args ...string) *exec.Cmd {
		if exe == cli {
			args = append([]string{"--node", node}, args...)
		}
		cmd := exec.CommandContext(ctx, exe, args...)
		cmd.Dir, cmd.Env, cmd.WaitDelay = dir, []string{}, time.Second
		return cmd
	}
	run := func(ok bool, exe string, args ...string) []byte {
		t.Helper()
		lifetime, stop := context.WithTimeout(ctx, 25*time.Second)
		defer stop()
		cmd := command(lifetime, exe, args...)
		if exe == signer {
			// os/exec copies this reader to an anonymous stdin pipe.
			cmd.Stdin = bytes.NewReader(pass)
		}
		var logs bytes.Buffer
		cmd.Stderr = &logs
		data, err := cmd.Output()
		noSecrets(data)
		noSecrets(logs.Bytes())
		var exit *exec.ExitError
		if lifetime.Err() != nil || ok && err != nil || !ok && (!errors.As(err, &exit) || exit.ExitCode() != 1 || len(data) != 0) {
			t.Fatalf("unexpected %s outcome: %v", args[0], err)
		}
		if ok && (bytes.Count(data, []byte{'\n'}) != 1 || data[len(data)-1] != '\n') {
			t.Fatalf("invalid %s output framing", args[0])
		}
		return data
	}
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		paperFixtureOK(t, os.WriteFile(path, data, 0600))
		return path
	}
	plan, env, src := project(t)
	frozen, err := Freeze(ctx, plan, env, src, cacheDir)
	paperFixtureOK(t, err)
	ownerHex := string(bytes.TrimSuffix(run(true, signer, "init", vault), []byte{'\n'}))
	owner := policy.Key(paperCLIHex(t, ownerHex, 32))
	audience, _ := testKey(t)
	flags := []string{
		"--public-source", "--template-root", root, "--cache", cacheDir,
		"--index", write("index.rs", src[6].Data), "--lib", write("lib.rs", src[7].Data),
		"--owner", ownerHex, "--audience", hex.EncodeToString(audience[:]), "--builder", hex.EncodeToString(env.Builder[:]),
		"--image", hex.EncodeToString(env.Image[:]), "--toolchain", hex.EncodeToString(env.Toolchain[:]),
		"--packer", hex.EncodeToString(env.Packer[:]), "--harness", hex.EncodeToString(env.Harness[:]),
	}
	authorArgs := append([]string{"author-build", manifest}, flags...)
	run(false, cli, authorArgs...)                                               // no approval pipe, no signable output
	run(false, cli, append([]string{"author-build", manifest}, flags[1:]...)...) // no public-source consent
	author := command(ctx, cli, authorArgs...)
	input, err := author.StdinPipe()
	paperFixtureOK(t, err)
	output, err := author.StdoutPipe()
	paperFixtureOK(t, err)
	var logs bytes.Buffer
	author.Stderr = &logs
	paperFixtureOK(t, author.Start())
	defer func() {
		if author.ProcessState == nil {
			cancel()
			_ = input.Close()
			_ = output.Close()
			_ = author.Wait()
		}
		noSecrets(logs.Bytes())
	}()
	stdout := bufio.NewReaderSize(output, 64<<10)
	line := func(target any) []byte {
		t.Helper()
		data, err := stdout.ReadSlice('\n')
		if err == io.EOF {
			exitErr := author.Wait()
			noSecrets(logs.Bytes())
			for _, reason := range []string{"expected public source consent", "invalid command or flags", "cannot freeze", "build review rejected", "expected a matching", "invalid input", "panic:"} {
				if bytes.HasPrefix(logs.Bytes(), []byte(reason)) {
					t.Fatalf("author-build stopped early (%s): %v", reason, exitErr)
				}
			}
			t.Fatalf("author-build stopped early: %v", exitErr)
		}
		if err != nil || json.Unmarshal(data, target) != nil {
			t.Fatalf("invalid author-build response: %v", err)
		}
		noSecrets(data)
		return bytes.Clone(data)
	}
	var request struct {
		Review    string `json:"review_sha256"`
		Hex       string `json:"request_hex"`
		Agent     string `json:"agent_id"`
		Author    string `json:"author_public"`
		Head      string `json:"head_sha256"`
		Candidate string `json:"candidate_operation"`
		Rebuild   string `json:"rebuild_operation"`
	}
	first := line(&request)
	raw := paperCLIHex(t, request.Hex, 0)
	review := sha256.Sum256(raw)
	if len(raw) > 512 || request.Review != hex.EncodeToString(review[:]) {
		t.Fatal("review digest does not match the request")
	}
	pins := PaperPins{
		Owner: owner, Audience: audience, Generation: 1,
		Author: Author{ID: workload.AgentID(paperCLIHex(t, request.Agent, 32)), Key: policy.Key(paperCLIHex(t, request.Author, 32))},
	}
	head, operations := paperCLICommitments(t, raw, frozen.Preview(), pins)
	if request.Head != hex.EncodeToString(head[:]) || request.Candidate != hex.EncodeToString(operations[0][:]) ||
		request.Rebuild != hex.EncodeToString(operations[1][:]) {
		t.Fatal("policy or operation digests do not match the independently frozen binding")
	}
	flags = append(flags, "--agent", request.Agent, "--author", request.Author)
	requestFile := write("request.hex", []byte(request.Hex+"\n"))
	reviewArgs := append([]string{"review-build", manifest, requestFile}, flags...)
	if !bytes.Equal(first, run(true, cli, reviewArgs...)) {
		t.Fatal("independent review did not reproduce the author's request")
	}
	change := func(args []string, name, value string) []string {
		t.Helper()
		i := slices.Index(args, name)
		if i < 0 || i+1 >= len(args) {
			t.Fatal("missing test option")
		}
		changed := slices.Clone(args)
		changed[i+1] = value
		return changed
	}
	// Change the revision without changing the signed input byte count.
	changedSource := write("changed.rs", bytes.Replace(src[6].Data, []byte("public author revision 2"), []byte("public author revision 3"), 1))
	run(false, cli, change(reviewArgs, "--index", changedSource)...)
	run(false, signer, "approve-build", vault, ownerHex, "research", request.Head, request.Hex)
	approval := run(true, signer, "approve-build", vault, ownerHex, "research", request.Review, request.Hex)
	if n, err := input.Write(approval); err != nil || n != len(approval) {
		t.Fatal("could not deliver owner approval", err)
	}
	paperFixtureOK(t, input.Close())
	var proposal struct {
		Hex    string `json:"proposal_hex"`
		Digest string `json:"proposal_sha256"`
	}
	line(&proposal)
	if _, err := stdout.ReadByte(); err != io.EOF {
		t.Fatal("unexpected extra author output", err)
	}
	paperFixtureOK(t, author.Wait())
	packet := paperCLIHex(t, proposal.Hex, 0)
	sum := sha256.Sum256(packet)
	if proposal.Digest != hex.EncodeToString(sum[:]) {
		t.Fatal("proposal digest mismatch")
	}
	// A new author process must not reuse the original identity or accept a
	// previous approval, even with the same files, owner and build environment.
	retry := command(ctx, cli, authorArgs...)
	retry.Stdin = bytes.NewReader(approval)
	var retryLogs bytes.Buffer
	retry.Stderr = &retryLogs
	rejected, err := retry.Output()
	noSecrets(rejected)
	noSecrets(retryLogs.Bytes())
	var exit *exec.ExitError
	var other struct {
		Author   string `json:"author_public"`
		Proposal string `json:"proposal_hex"`
	}
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || json.Unmarshal(rejected, &other) != nil ||
		other.Author == "" || other.Author == request.Author || other.Proposal != "" {
		t.Fatal("another author reused the approval or failed to start", err)
	}
	proposalFile := write("proposal.hex", []byte(proposal.Hex))
	verifyArgs := append([]string{"verify-build", manifest, proposalFile}, flags...)
	verifyArgs = append(verifyArgs, "--review", request.Review, "--head", request.Head)
	var result struct {
		Verified bool   `json:"signature_verified"`
		Proposal string `json:"proposal_sha256"`
		Review   string `json:"review_sha256"`
		Head     string `json:"head_sha256"`
	}
	if json.Unmarshal(run(true, cli, verifyArgs...), &result) != nil || !result.Verified ||
		result.Proposal != proposal.Digest || result.Head != request.Head || result.Review != request.Review {
		t.Fatal("independent verification did not confirm both signatures")
	}
	wrong, _ := testKey(t)
	wrongKey := hex.EncodeToString(wrong[:])
	for name, value := range map[string]string{
		"--index": changedSource, "--review": request.Head, "--head": request.Review,
		"--agent": request.Review, "--owner": wrongKey, "--audience": wrongKey,
		"--author": wrongKey, "--builder": wrongKey, "--image": request.Head,
	} {
		run(false, cli, change(verifyArgs, name, value)...)
	}
	// An offline packet alone cannot initialize a controller. Require the
	// operator's explicit command and an existing, unlocked, enrolled peer.
	controller := filepath.Join(dir, "controller")
	accept := append([]string{"accept-build-head"}, verifyArgs[1:]...)
	accept = append(accept, "--profile", controller)
	run(false, cli, accept...)
	if _, err := os.Lstat(controller); !os.IsNotExist(err) {
		t.Fatal("missing profile was created")
	}
	locked, err := profile.Open(controller)
	paperFixtureOK(t, err)
	enrolled := ledger(t, locked.Dir(), audience)
	paperFixtureOK(t, enrolled.Shutdown(ctx))
	run(false, cli, accept...)
	paperFixtureOK(t, locked.Close())
	run(false, cli, change(accept, "--head", request.Review)...)
	for range 2 {
		var accepted struct {
			OK         bool   `json:"checkpoint_accepted"`
			Head       string `json:"head_sha256"`
			Generation string `json:"generation"`
		}
		if json.Unmarshal(run(true, cli, accept...), &accepted) != nil || !accepted.OK || accepted.Generation != "1" || accepted.Head != request.Head {
			t.Fatal("checkpoint confirmation did not match the reviewed head")
		}
	}
	// Preserve canonical framing while changing each author signature and
	// then exchanging two otherwise valid signatures between operations.
	for _, which := range []int{0, 1, 2} {
		altered, err := records.DecodeUnsigned[paperPacket](packet)
		paperFixtureOK(t, err)
		if which == 2 {
			altered.Signatures[0], altered.Signatures[1] = altered.Signatures[1], altered.Signatures[0]
		} else {
			sig := altered.Signatures[which]
			sig[len(sig)-1] ^= 1
		}
		corrupt, err := records.Canonical(altered)
		paperFixtureOK(t, err)
		write("proposal.hex", []byte(hex.EncodeToString(corrupt)+"\n"))
		run(false, cli, verifyArgs...)
	}
	paperCLIAdmission(t, ctx, controller, frozen, pins, review, head, operations, packet)
}

func paperCLIHex(t *testing.T, value string, size int) []byte {
	t.Helper()
	b, err := hex.DecodeString(value)
	if err != nil || len(b) == 0 || size != 0 && len(b) != size || hex.EncodeToString(b) != value {
		t.Fatal("invalid lowercase hex field")
	}
	return b
}

// Decode the public review independently of the CLI. Reconstruct the head
// from our own frozen recipe and the exact validity interval in the request.
func paperCLICommitments(t *testing.T, raw []byte, p Preview, pins PaperPins) (policy.Digest, [2]policy.Digest) {
	t.Helper()
	type review struct {
		_                                struct{} `cbor:",toarray"`
		Domain                           string
		Major                            uint64
		Network                          string
		Owner, Audience, Author, Builder policy.Key
		Plan, Revision, Resource         policy.Digest
		Input                            uint32
		Generation                       uint64
		Previous, ID                     policy.Digest
		Starts, Expires                  int64
	}
	r, err := records.DecodeUnsigned[review](raw)
	if err != nil || r.Domain != "bunker/paper-build-review" || r.Major != 1 || r.Network != "research" ||
		r.Owner != pins.Owner || r.Audience != pins.Audience || r.Author != pins.Author.Key || r.Builder != p.Environment.Builder ||
		r.Plan != p.Plan || r.Revision != p.Revision || r.Resource != p.Binding.Scope.Resource || r.Input != p.Binding.Maximum.InputBytes ||
		r.Generation != 1 || r.Previous != (policy.Digest{}) || r.ID == (policy.Digest{}) || r.Starts <= 0 || r.Expires-r.Starts != 600 {
		t.Fatal("review does not match expected recipe, roles or validity", err)
	}
	id := r.ID
	r.ID = policy.Digest{}
	operation, err := digest([]any{"bunker/paper-build-operation", uint64(1), pins.Author.ID, r})
	if err != nil || id != operation {
		t.Fatal("grant ID does not bind the agent and operation", err)
	}
	rebuild, err := digest([]any{"bunker/paper-build-rebuild", uint64(1), operation})
	paperFixtureOK(t, err)
	head := policy.Head{Network: p.Network, Audience: pins.Audience, Generation: 1, NotBefore: r.Starts, Expires: r.Expires, Bindings: []policy.Binding{p.Binding}}
	payload, err := head.Payload()
	paperFixtureOK(t, err)
	return sha256.Sum256(payload), [2]policy.Digest{operation, rebuild}
}

func paperCLIAdmission(t *testing.T, ctx context.Context, path string, snapshot *Snapshot, pins PaperPins, review, head policy.Digest, operations [2]policy.Digest, packet []byte) {
	t.Helper()
	clock := testkit.NewClock(time.Now())
	verified, err := snapshot.VerifyPaper(ctx, pins, review, head, packet, clock)
	paperFixtureOK(t, err)
	anchor := policy.Anchor{Network: "research", Owner: pins.Owner, Audience: pins.Audience, Generation: 1, Head: head}
	p, err := profile.OpenExisting(path)
	paperFixtureOK(t, err)
	defer p.Close()
	db, err := storage.OpenExisting(ctx, p.Dir())
	paperFixtureOK(t, err)
	defer db.Close()
	e, err := db.LoadBuildAuthority(ctx, anchor, clock)
	paperFixtureOK(t, err)
	if r, ticket, err := verified.AdmitRebuild(ctx, db, e, nil); err == nil || ticket != nil || r != (storage.BuildReceipt{}) {
		t.Fatal("rebuild authorized without a candidate", err)
	}
	start := make(chan struct{})
	var calls sync.WaitGroup
	tickets := make(chan *Ticket, 8)
	for range cap(tickets) {
		calls.Go(func() {
			<-start
			r, ticket, err := verified.Admit(ctx, db, e)
			if err != nil || r.Ordinal != 1 || r.Replay != (ticket == nil) {
				t.Error("inconsistent duplicate admission", r, err)
			}
			if ticket != nil {
				tickets <- ticket
			}
		})
	}
	close(start)
	calls.Wait()
	if len(tickets) != 1 {
		t.Fatalf("got %d launch opportunities for the same operation", len(tickets))
	}
	candidate := <-tickets
	second, rebuild, err := verified.AdmitRebuild(ctx, db, e, candidate)
	if err != nil || second != (storage.BuildReceipt{Ordinal: 2}) || rebuild == nil || candidate.state == nil || rebuild.state == nil {
		t.Fatal("paired rebuild admission", second, err)
	}
	a, b := candidate.state.attempt, rebuild.state.attempt
	if a.Intent.ID != operations[0] || b.Intent.ID != operations[1] || a.Ordinal != 1 || b.Ordinal != 2 ||
		a.Intent.Grant != b.Intent.Grant || a.Intent.Grant == (policy.Digest{}) || a.ProposalHash == b.ProposalHash {
		t.Fatal("signed candidate and rebuild do not form the reviewed pair")
	}
	if r, ticket, err := verified.AdmitRebuild(ctx, db, e, candidate); err != nil || ticket != nil ||
		r != (storage.BuildReceipt{Ordinal: 2, Replay: true}) {
		t.Fatal("duplicate rebuild received a new ticket or changed receipt", r, err)
	}
	paperFixtureOK(t, db.Shutdown(ctx))
	reopened, err := storage.OpenExisting(ctx, path)
	paperFixtureOK(t, err)
	defer reopened.Close()
	wrong := anchor
	wrong.Head[0] ^= 1
	if e, err := reopened.LoadBuildAuthority(ctx, wrong, clock); e != nil || !errors.Is(err, policy.ErrStale) {
		t.Fatal("loaded authority with an incorrect checkpoint", err)
	}
	current, err := reopened.LoadBuildAuthority(ctx, anchor, clock)
	paperFixtureOK(t, err)
	again, err := snapshot.VerifyPaper(ctx, pins, review, head, packet, clock)
	paperFixtureOK(t, err)
	r, ticket, err := again.Admit(ctx, reopened, current)
	if err != nil || ticket != nil || r != (storage.BuildReceipt{Ordinal: 1, Replay: true}) {
		t.Fatal("restart changed the receipt or authorized a second launch", r, err)
	}
	clock.Advance(601 * time.Second)
	if r, ticket, err := again.Admit(ctx, reopened, current); !errors.Is(err, policy.ErrStale) || ticket != nil || r != (storage.BuildReceipt{}) {
		t.Fatal("expired build grant recovered a receipt")
	}
	paperFixtureOK(t, reopened.Shutdown(ctx))
}
