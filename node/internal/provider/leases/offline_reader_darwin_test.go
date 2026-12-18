//go:build integration && darwin && cgo

package leases

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"bunker.local/node/internal/p2p"
)

type offlineRead struct {
	reader                   *stageProcess
	uri, release, activation string
}

// The optional owner action runs after activation approval. The reader
// starts only after the owner has gone offline and B has restarted alone.
func (r requesterScenario) startOfflineReader(t *testing.T, beforeClose func(activation string)) offlineRead {
	t.Helper()
	return r.startReplicaReader(t, func(activation string) {
		if beforeClose != nil {
			beforeClose(activation)
		}
		r.closeOwner()
	})
}

// Stop every original server and start an independent reader against B.
// During a sequence of upgrades the owner can still authorize the next release.
func (r requesterScenario) startReplicaReader(t *testing.T, afterApproval func(string)) offlineRead {
	t.Helper()
	a, b, c := r.a, r.b, r.c
	a.reserveCLI(t, r.dep, r.selection, true)
	b.awaitStaged(t)
	c.awaitStaged(t)
	launch := r.launchCLI(t, true, r.selection, "", nil)
	raw, err := hex.DecodeString(launch.Activation)
	if err != nil || len(raw) != 32 || launch.RecoveryOnly {
		t.Fatal("invalid activation")
	}
	digest := [32]byte(raw)
	packet, err := hex.DecodeString(launch.Packet)
	if err != nil {
		t.Fatal("invalid activation packet")
	}
	signed := r.approve(true, digest, packet)
	if afterApproval != nil {
		afterApproval(launch.Activation)
	}
	r.launchCLI(t, true, r.selection, launch.Activation, signed)
	a.stop(t)
	b.stop(t)
	c.stop(t)

	// B alone serves the signed deployment. An independent reader has no
	// access to the owner's profile.
	profile, key := readerProfile(t)
	reader := &stageProcess{dir: privateDir(t), profile: profile, key: key}
	b.serve(t, p2p.PaperListing{
		Release: r.f.envelope, Activation: signed,
		Contacts: []p2p.Contact{a.contact, b.contact, c.contact},
	}, digest, key, r.members[1].Slot.ID, true)
	encode := hex.EncodeToString
	pin := r.f.pin
	release := encode(pin.Digest[:])
	agent := encode(pin.Agent[:])
	gen := strconv.FormatUint(pin.Generation, 10)
	owner := encode(pin.Owner[:])
	releaseText := []byte(encode(r.f.envelope) + "\n")
	activationText := []byte(encode(signed) + "\n")
	genesis, history := r.f.history(t)
	reader.start(t, []string{
		"--network", pin.Network, "--invite", encode(b.key), "--reader-seed", encode(b.key) + "@" + b.contact.Addrs[0],
		"--reader-plan", local(t, "paper-index.yaml"), "--reader-owner", owner, "--reader-agent", agent,
		"--reader-generation", gen, "--reader-release", release, "--reader-genesis", genesis, "--reader-history", history,
		"--reader-release-approval", stageFile(t, filepath.Join(reader.dir, "release.hex"), releaseText, 0600),
		"--reader-activation", launch.Activation,
		"--reader-activation-approval", stageFile(t, filepath.Join(reader.dir, "activation.hex"), activationText, 0600),
	}, "/ip4/127.0.0.1/tcp/0", "")

	return offlineRead{
		reader: reader, uri: "bunker://" + agent + "/paper-index@" + release,
		release: release, activation: launch.Activation,
	}
}

func (s offlineRead) query(t *testing.T, id, route, input, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunker"), "query-public", s.uri, route, input,
		"--public", "--profile", s.reader.profile, "--generation", s.reader.generation, "--activation", s.activation,
		"--id", id, "--timeout", "10s")
	cmd.Dir, cmd.Env, cmd.WaitDelay = s.reader.dir, []string{}, time.Second
	out, err := cmd.Output()
	var row map[string]string
	if err != nil || ctx.Err() != nil || json.Unmarshal(out, &row) != nil || len(row) != 5 ||
		row["request_id"] != id || row["generation"] != s.reader.generation || row["release_sha256"] != s.release ||
		row["activation_sha256"] != s.activation || row["reply"] != want {
		t.Fatal("unexpected native result", id, err)
	}
}
