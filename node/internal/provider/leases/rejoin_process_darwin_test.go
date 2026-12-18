//go:build integration && darwin && cgo

package leases

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/p2p"
)

func (r requesterScenario) commitHandover(t *testing.T) ([32]byte, []byte) {
	t.Helper()
	r.a.reservePlacementCLI(t, r.dep, r.selection, true, true)
	r.b.awaitStaged(t)
	r.c.awaitStaged(t)
	launch := r.launchPlacementCLI(t, true, true, r.selection, "", nil)
	raw, err := hex.DecodeString(launch.Activation)
	if err != nil || len(raw) != 32 || launch.RecoveryOnly {
		t.Fatal("no new launch decision")
	}
	packet, err := hex.DecodeString(launch.Packet)
	if err != nil {
		t.Fatal(err)
	}
	digest := [32]byte(raw)
	signed := r.approve(true, digest, packet)
	r.launchPlacementCLI(t, true, true, r.selection, launch.Activation, signed)
	for _, s := range []*stageProcess{r.a, r.b, r.c, r.d} {
		s.stop(t)
	}
	return digest, signed
}

// TestDaemonRejoinRenewal keeps all four identities and profiles. Only the
// owner can approve a fresh schedule after the previous reservation ends.
func TestDaemonRejoinRenewal(t *testing.T) {
	encode := hex.EncodeToString
	const margin = 40 * time.Millisecond
	wait := func(ms int64) {
		t.Helper()
		timer := time.NewTimer(time.Until(time.UnixMilli(ms).Add(margin)))
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		}
	}
	prior := newRequesterPlacementUntil(t, false, 0, 30*time.Second, 42*time.Second)
	old, _ := prior.commitHandover(t)
	a, b, c, d := prior.a, prior.b, prior.c, prior.d
	wait(prior.members[3].Slot.StartsMS)
	a.startScheduledReader(t, prior.f, encode(old[:]), nil, prior.dep, prior.selection, d)
	oldEnd := prior.members[3].Slot.EndsMS
	state := a.availability(t, false, encode(prior.f.pin.Digest[:]), encode(old[:]), prior.members[3].Slot.StartsMS, oldEnd)
	if names(state.Eligible) != "BCD" {
		t.Fatal("old hybrid still eligible")
	}
	a.stop(t)
	next := prior
	next.f, next.approve = prior.f.renew()
	if next.f.pin.Generation != prior.f.pin.Generation+1 || next.f.verify(t).Previous() != prior.f.pin.Digest {
		t.Fatal("unrelated release")
	}
	t.Log("A returned as a reader while D held slot one")
	wait(oldEnd)
	next = next.beginPlacement(t, false, 0, 55*time.Second, 2*time.Minute)
	if next.dep == prior.dep || next.selection == prior.selection {
		t.Fatal("reused old placement")
	}
	for i, m := range next.members {
		before := prior.members[i].Slot
		if m.Slot.Provider != before.Provider || m.Slot.ID == before.ID || m.Slot.Job == before.Job || m.Slot.StartsMS < oldEnd {
			t.Fatal("renewal forked or overlapped", i)
		}
	}
	digest, signed := next.commitHandover(t)
	next.closeOwner()
	if old == digest {
		t.Fatal("reused activation")
	}
	dir := privateDir(t)
	reader := &stageProcess{dir: dir, profile: filepath.Join(dir, "client")}
	reader.start(t, nil, "", "")
	reader.stop(t)
	listing := p2p.PaperListing{Release: next.f.envelope, Activation: signed, Contacts: []p2p.Contact{a.contact, b.contact, c.contact, d.contact}}
	flags := a.resumeFlags(t, listing, digest, reader.key, "", next.selection, true)
	flags = append(flags, "--resume-clock-error-ms", "40")
	a.start(t, flags, next.listen, "")
	reader.startStandbyReader(t, next.f, encode(digest[:]), signed, a)
	release := encode(next.f.pin.Digest[:])
	uri := "bunker://" + encode(next.f.pin.Agent[:]) + "/paper-index@" + release
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunker"), "query-public", uri, "search", "search", "--profile", reader.profile, "--generation", reader.generation, "--public", "--id", "renewed", "--activation", encode(digest[:]), "--timeout", "10s")
	cmd.Dir, cmd.Env, cmd.WaitDelay = dir, []string{}, time.Second
	out, err := cmd.Output()
	var row map[string]string
	if err != nil || json.Unmarshal(out, &row) != nil || row["activation_sha256"] != encode(digest[:]) || row["release_sha256"] != release || row["reply"] != "p002\np003" {
		t.Fatal("renewed public read", err)
	}
	report := reader.availability(t, false, release, encode(digest[:]), next.members[3].Slot.StartsMS, next.members[3].Slot.EndsMS)
	if names(report.Eligible) != "ABC" {
		t.Fatal("renewal exceeded placement limit")
	}
	report.checkRead(t, "answered", "A", "A", "A")
	reader.stop(t)
	a.stop(t)
	t.Log("fresh owner approval and four new reservations restored A as the only online provider")
}
