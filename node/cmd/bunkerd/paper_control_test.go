package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
	"google.golang.org/protobuf/proto"
)

// The synthetic owner is separate from the daemon. Reconstruct the head and
// grant from the reviewed fields and sign both, never the outer proposal.
func approvePaperTest(t *testing.T, key ed25519.PrivateKey, x *v1.PaperSources, r *v1.PaperBuildReview) []byte {
	t.Helper()
	sign := func(payload []byte, err error) []byte {
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := records.Seal(key, payload)
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	b := policy.Binding{
		Scope:   policy.Scope{Binding: "build", Operation: policy.Build, Class: policy.Public, Resource: policy.Digest(r.Resource), Destination: policy.Digest(r.Destination)},
		Maximum: policy.Limits{InputBytes: r.InputSize}, Phases: policy.Plan | policy.Admission | policy.Invocation,
	}
	h := policy.Head{Network: r.Network, Audience: policy.Key(x.Audience), Generation: x.Generation, NotBefore: r.Start, Expires: r.End, Bindings: []policy.Binding{b}}
	payload, err := h.Payload()
	if err != nil || sha256.Sum256(payload) != [32]byte(r.Head) {
		t.Fatal("mismatched reviewed head", err)
	}
	g := policy.Grant{Network: h.Network, Audience: h.Audience, Head: policy.Digest(r.Head), Generation: h.Generation, ID: policy.Digest(r.Candidate),
		Issuer: policy.Key(x.Owner), Subject: policy.Key(r.Author), NotBefore: h.NotBefore, Expires: h.Expires, Permission: b}
	raw, err := records.Canonical([]any{"bunker/paper-build-approval", uint64(1), r.Review, sign(h.Payload()), sign(g.Payload())})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPaperControlSession(t *testing.T) {
	cache := os.Getenv("BUNKER_TEST_CRATE_CACHE")
	if cache == "" {
		t.Skip("requires local pinned archives, see make build-admission-check")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	target, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(target, 0700) != nil {
		t.Fatal("profile")
	}
	id, err := peer.LoadOrCreate(target)
	if err != nil {
		t.Fatal(err)
	}
	audience := id.Public()
	makeReader(t, target, id, true)
	_ = id.Close()
	dir, err := os.MkdirTemp("/tmp", "bk-auth-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	p, err := profile.OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	db, err := storage.Open(ctx, p.Dir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.BindPeer(ctx, testkit.NewSigner(t).Public); err != nil {
		t.Fatal(err)
	}
	server, err := api.Start(api.Config{State: db, Dir: p.Dir(), Agents: struct{ api.AgentHost }{}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(ctx)
	client, err := api.Dial(ctx, p.Dir(), "cli")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	x := &v1.PaperSources{Public: true, Manifest: read("paper-index.yaml"), TemplateRoot: root, Cache: cache,
		Index: read("sdk/rust/paper-index/src/index.rs"), Lib: read("sdk/rust/paper-index/src/lib.rs"),
		Owner: public, Audience: audience, Builder: testkit.NewSigner(t).Public, Generation: 1,
		Image: bytes.Repeat([]byte{1}, 32), Toolchain: bytes.Repeat([]byte{2}, 32), Packer: bytes.Repeat([]byte{3}, 32), Harness: bytes.Repeat([]byte{4}, 32)}
	review := func() *v1.PaperBuildReview {
		t.Helper()
		r, err := client.ReviewPaperBuild(ctx, &v1.ReviewPaperBuildRequest{Header: client.Header(""), Source: x, Lifetime: 120})
		if err != nil {
			t.Fatal("author", err)
		}
		return r
	}
	r := review()
	propose := func(answer []byte, cancel bool) (*v1.PaperProposal, error) {
		return client.ProposePaperBuild(ctx, &v1.ProposePaperBuildRequest{Header: client.Header(""), Review: r.Review, Approval: answer, Cancel: cancel})
	}
	if _, err := propose(nil, true); err != nil {
		t.Fatal(err)
	}
	if _, err := propose(approvePaperTest(t, key, x, r), false); err == nil {
		t.Fatal("accepted after cancellation")
	}
	r = review()
	approved := approvePaperTest(t, key, x, r)
	bad := bytes.Clone(approved)
	bad[len(bad)-1] ^= 1
	if _, err := propose(bad, false); err == nil {
		t.Fatal("accepted wrong signature")
	}
	if _, err := propose(approved, false); err == nil {
		t.Fatal("failed approval kept author key usable")
	}
	r = review()
	confirm, err := client.ReviewPaperBuild(ctx, &v1.ReviewPaperBuildRequest{Header: client.Header(""), Source: x, Agent: r.Agent, Author: r.Author, Request: r.Request})
	if err != nil || !proto.Equal(r, confirm) {
		t.Fatal("independent review", err)
	}
	approved = approvePaperTest(t, key, x, r)
	proposal, err := propose(approved, false)
	if err != nil {
		t.Fatal("proposal", err)
	}
	if _, err := propose(approved, false); err == nil {
		t.Fatal("approval replay")
	}
	packet := &v1.PaperBuildPacket{Source: x, Agent: r.Agent, Author: r.Author, Review: r.Review, Head: r.Head, Proposal: proposal.Proposal}
	verified, err := client.VerifyPaperBuild(ctx, &v1.VerifyPaperBuildRequest{Header: client.Header(""), Packet: packet})
	if err != nil || !bytes.Equal(verified.ProposalSha256, proposal.Digest) {
		t.Fatal("verification", err)
	}
	changed := proto.Clone(packet).(*v1.PaperBuildPacket)
	changed.Source.Index = append(changed.Source.Index, ' ')
	if _, err := client.VerifyPaperBuild(ctx, &v1.VerifyPaperBuildRequest{Header: client.Header(""), Packet: changed}); err == nil {
		t.Fatal("changed source accepted")
	}
	if _, err := client.ApplyPaperBuild(ctx, &v1.ApplyPaperBuildRequest{Header: client.Header(""), Packet: packet, Action: "checkpoint"}); err == nil {
		t.Fatal("regular daemon wrote checkpoint")
	}
	apply := func(packet *v1.PaperBuildPacket, want bool) {
		t.Helper()
		ready := make(readerReady, 1)
		done := make(chan error, 1)
		go func() { done <- servePaperControl(ctx, target, ready) }()
		var socket string
		select {
		case socket = <-ready:
		case err := <-done:
			t.Fatal(err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		control, err := api.Dial(ctx, socket, "cli")
		if err != nil {
			t.Fatal(err)
		}
		defer control.Close()
		if _, err := control.GetStatus(ctx, &v1.StatusRequest{Header: control.Header("")}); err == nil {
			t.Fatal("maintenance yielded node status")
		}
		result, err := control.ApplyPaperBuild(ctx, &v1.ApplyPaperBuildRequest{Header: control.Header(""), Packet: packet, Action: "checkpoint"})
		if (err == nil) != want || want && (result.Generation != 1 || !bytes.Equal(result.Head, r.Head)) {
			t.Fatal("checkpoint", err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if _, err = os.Stat(socket); !os.IsNotExist(err) {
			t.Fatal("maintenance endpoint retained")
		}
	}
	apply(changed, false)
	apply(packet, true)
	apply(packet, true)
}
