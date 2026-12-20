package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
)

func TestLinuxBuildReview(t *testing.T) {
	dir := t.TempDir()
	hash := func(text string) string { return buildHex(sha256.Sum256([]byte(text))) }
	component := "\x00asm\x0d\x00\x01\x00synthetic program"
	test := wasmapp.Receipt{Profile: "local-c-v1", Source: hash("source"), Image: hash("toolchain"), Kit: hash("kit"), Route: "shift",
		Input: hash("xyz"), Expected: hash("abc"), Core: hash("core"), Component: hash(component), Builds: 2}
	raw, err := json.Marshal(test)
	if err != nil {
		t.Fatal(err)
	}
	componentPath := filepath.Join(dir, "agent.wasm")
	if os.WriteFile(componentPath, []byte(component), 0600) != nil || os.WriteFile(filepath.Join(dir, "receipt.json"), raw, 0600) != nil {
		t.Fatal("could not write fixture")
	}
	var b linuxBuild
	if err := b.inspect(t.Context(), dir, "xyz", test.Component, hash(string(raw))); err != nil || b.size != len(component) {
		t.Fatal("finished build rejected", err)
	}
	for _, args := range [][]string{{"xy", "", ""}, {"xyz", hash("not the program"), ""}, {"xyz", "", hash("not the receipt")}} {
		if err := b.inspect(t.Context(), dir, args[0], args[1], args[2]); err == nil {
			t.Fatal("accepted altered build pin or input")
		}
	}
	if os.WriteFile(componentPath, []byte(component+" changed"), 0600) != nil || b.inspect(t.Context(), dir, "xyz", "", "") == nil {
		t.Fatal("expected component mismatch")
	}
	if os.Rename(componentPath, componentPath+".old") != nil || os.Symlink(componentPath+".old", componentPath) != nil ||
		b.inspect(t.Context(), dir, "xyz", "", "") == nil {
		t.Fatal("followed a component symlink")
	}
}

func TestLinuxResumeChecksOriginalAndProofs(t *testing.T) {
	owner, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	program := []byte("\x00asm\x0d\x00\x01\x00")
	component := sha256.Sum256(program)
	r := wasmapp.Release{Domain: "bunker/wasm-release", Network: "wasm", Version: 3, Generation: 1, Agent: [32]byte{1}, Owner: [32]byte(owner),
		Receipt: [32]byte{2}, Component: component, Size: uint32(len(program)), Chunks: [][32]byte{component}, Memory: rpc.MinimalMemory,
		Routes: []string{"shift"}, Probe: []byte("xyz"), Expected: sha256.Sum256([]byte("abc")), Issued: now.Unix(), Expires: now.Unix() + 600}
	a := &pb.Agent{Id: r.Agent[:], Name: "shift", Owner: owner, Component: r.Component[:], Routes: r.Routes, CreatedUnix: uint64(r.Issued), ExpiresUnix: uint64(r.Expires)}
	var identities [3]*peer.Identity
	for i := range identities {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		id, err := peer.LoadOrCreate(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = id.Close() })
		identities[i] = id
		r.Providers[i] = [32]byte(id.Public())
		r.Endpoints[i] = fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", 4100+i)
		spare, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Spares = append(r.Spares, wasmapp.Spare{Slot: uint64(i + 1), Key: [32]byte(spare), Endpoint: fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", 4200+i)})
		a.Clones = append(a.Clones, &pb.Clone{Slot: uint32(i + 1), Provider: id.Public(), Spare: spare})
	}
	body, err := r.Payload(now)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(body)
	a.Release = pin[:]
	terms := &pb.DeploymentTermsReply{Scope: "existing", Agent: a.Id, Release: pin[:], ReleasePayload: body, MemoryBytes: r.Memory, Seconds: 600}
	if _, err := originalRelease(a, terms, now); err != nil {
		t.Fatal(err)
	}
	b := linuxBuild{agentDeployment: agentDeployment{name: a.Name, component: component, receipt: r.Receipt, owner: r.Owner, input: r.Probe, seconds: 600, memory: r.Memory},
		test: wasmapp.Receipt{Route: r.Routes[0], Expected: buildHex(r.Expected)}, program: program}
	draft := &pb.PreparedAgent{Agent: a, ReleasePayload: body}
	if err := b.verify(draft, now); err != nil {
		t.Fatal(err)
	}
	b.test.Expected = buildHex(sha256.Sum256(nil))
	if b.verify(draft, now) == nil {
		t.Fatal("mismatched canary accepted")
	}
	terms.Seconds++
	if _, err := originalRelease(a, terms, now); err == nil {
		t.Fatal("runtime changed")
	}
	terms.Seconds--
	body[0] ^= 1
	if _, err := originalRelease(a, terms, now); err == nil {
		t.Fatal("different release accepted")
	}
	body[0] ^= 1
	approved, err := records.Seal(key, body)
	if err != nil {
		t.Fatal(err)
	}
	var proofs [3][]byte
	for i, id := range identities {
		proofs[i], err = id.SignWasmReady(pin, r.Component, r.Size, now.Unix(), r.Expires)
		if err != nil {
			t.Fatal(err)
		}
	}
	packet, activation, err := r.Prepare(approved, proofs, now)
	if err != nil {
		t.Fatal(err)
	}
	response := &pb.AgentProof{Agent: a.Id, Release: a.Release, Activation: activation[:], Evidence: packet}
	if err := linuxVerifyProof(r, pin, response, now); err != nil {
		t.Fatal(err)
	}
	if linuxVerifyProof(r, pin, response, now.Add(121*time.Second)) == nil {
		t.Fatal("stale proofs passed")
	}
	packet[len(packet)-1] ^= 1
	if linuxVerifyProof(r, pin, response, now) == nil {
		t.Fatal("changed proof passed")
	}
}

func TestLinuxOwnerNeedsTerminal(t *testing.T) {
	dir := t.TempDir()
	vault := filepath.Join(dir, "new", "owner.vault")
	for _, action := range []string{"make", "check", "restore"} {
		if _, _, err := runProduct(t, "kit", action, "--yes", "--json", "--vault", vault); err == nil || !strings.Contains(err.Error(), "foreground terminal") {
			t.Fatal("expected a foreground terminal refusal", err)
		}
	}
	if _, err := os.Lstat(filepath.Dir(vault)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("an unattended kit operation touched the vault folder")
	}
}
