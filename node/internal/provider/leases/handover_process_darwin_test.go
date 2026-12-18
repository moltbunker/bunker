//go:build integration && darwin && cgo

package leases

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/routing"
)

// All reservations cross real foreground daemons. The driver accesses
// only the CLI, public records and the disposable independent authority.
// A separate local authorization is needed to reopen the hybrid slot.
func TestDaemonHandover(t *testing.T) {
	r := newRequesterPlacement(t, true, 0, 2*time.Minute)
	a, b, c, d := r.a, r.b, r.c, r.d
	reserve := func(ok bool) []string {
		t.Helper()
		return a.reservePlacementCLI(t, r.dep, r.selection, true, ok)
	}
	launch := func(ok bool, activation string, approval []byte) launchReply {
		t.Helper()
		return r.launchPlacementCLI(t, true, ok, r.selection, activation, approval)
	}
	checkPending := func(revision string) {
		t.Helper()
		row := requesterCLI(t, a.profile, true, "inspect", r.dep)
		if row.Deployment != r.dep || row.Revision != revision || row.Phase != "pending" ||
			row.Handover != 0 || row.Expires != 0 || row.ClockError != 0 || row.LaunchState != "" || row.Activation != "" || row.LaunchApproval != "" || row.Deadline != 0 ||
			row.Ready == nil || *row.Ready != 0 || row.Retained == nil || *row.Retained != 0 {
			t.Fatal("unexpected pending handover at revision", revision)
		}
	}
	// A v1 command must not acquire even the first reservation.
	a.reserveCLI(t, r.dep, r.selection, false)
	checkPending("1")
	checkProviderActivity(t, a.dir, a.profile, a.generation, "STATE_READY", 0)

	// A, B and C commit before the unreachable fourth provider. Recover
	// all three local journals before completing the same placement.
	d.stop(t)
	reserve(false)
	checkPending("4")
	b.awaitStaged(t)
	c.awaitStaged(t)
	checkPending("4")
	launch(false, "", nil)
	a.crash(t)
	b.stop(t)
	c.stop(t)
	b.stage(t, r.members[1].Slot)
	c.stage(t, r.members[2].Slot)
	d.stage(t, r.members[3].Slot)
	a.start(t, r.args, r.listen, "")
	checkPending("4")
	receipts := reserve(true)
	b.awaitStaged(t)
	c.awaitStaged(t)
	checkPending("5")
	for _, node := range []*stageProcess{a, b, c, d} {
		checkProviderActivity(t, node.dir, node.profile, node.generation, "STATE_READY", 2)
	}
	select {
	case <-d.running.staged:
		t.Fatal("standby fetched during reservation")
	default:
	}
	a.reserveCLI(t, r.dep, r.selection, false)
	r.launchCLI(t, false, r.selection, "", nil)
	checkPending("5")

	first := launch(true, "", nil)
	if first.RecoveryOnly || first.Deadline > r.members[0].Slot.EndsMS || launch(true, "", nil) != first {
		t.Fatal("initial handover review changed or exceeded its signing window")
	}
	activation, err := hex.DecodeString(first.Activation)
	if err != nil || len(activation) != 32 {
		t.Fatal("invalid activation digest")
	}
	digest := [32]byte(activation)
	inspect := func(approval []byte, deadline int64) {
		t.Helper()
		row := requesterCLI(t, a.profile, true, "inspect", r.dep)
		state, hash := "prepared", ""
		if approval != nil {
			h := sha256.Sum256(approval)
			state, hash = "committed", hex.EncodeToString(h[:])
		}
		ready, retained := 0, 0
		if deadline != 0 {
			ready, retained = 3, 2
			deadline -= 40
		}
		if row.Deployment != r.dep || row.Selection != r.selection || row.Release != hex.EncodeToString(r.f.pin.Digest[:]) ||
			row.Revision != "5" || row.Activation != first.Activation || row.LaunchState != state || row.LaunchApproval != hash ||
			row.Handover != r.members[3].Slot.StartsMS || row.Expires != r.members[3].Slot.EndsMS || row.ClockError != 40 ||
			row.Deadline != deadline || row.Ready == nil || *row.Ready != ready || row.Retained == nil || *row.Retained != retained {
			t.Fatal("wrong durable handover decision or stale claim counts", state)
		}
	}
	inspect(nil, first.Deadline)
	packet, err := hex.DecodeString(first.Packet)
	if err != nil {
		t.Fatal("invalid launch packet")
	}
	original := r.approve(true, digest, packet)

	// Interrupt the requester after owner issuance. Also interrupt the
	// standby after acceptance. Its original receipt must survive both.
	a.crash(t)
	d.crash(t)
	a.start(t, r.args, r.listen, "")
	inspect(nil, 0)
	launch(false, first.Activation, original)
	// A persisted receipt does not mean this daemon has reconciled D.
	// Even with A/B/C available for all current probes, deny preparation.
	reserve(false)
	launch(false, "", nil)
	inspect(nil, 0)
	d.stage(t, r.members[3].Slot)
	checkProviderActivity(t, d.dir, d.profile, d.generation, "STATE_READY", 2)
	if !slices.Equal(reserve(true), receipts) {
		t.Fatal("receipt changed across handover recovery")
	}
	refreshed := launch(true, "", nil)
	if refreshed.Activation != first.Activation || !refreshed.RecoveryOnly || refreshed.Packet == first.Packet {
		t.Fatal("lost the original schedule or reused readiness evidence")
	}
	packet, err = hex.DecodeString(refreshed.Packet)
	if err != nil {
		t.Fatal("invalid recovery packet")
	}
	signed := r.approve(true, digest, packet)
	r.closeOwner()
	verifyActivationReportCLI(t, r.f, digest, signed, r.members[3].Slot.EndsMS, r.members)
	if bytes.Equal(signed, original) {
		t.Fatal("owner failed to bind fresh launch evidence")
	}
	grant, err := routing.RecoverWithSkew(t.Context(), r.f.verify(t), digest, signed, time.Now(), 40*time.Millisecond)
	if err != nil || grant.ExpiresMS() != r.members[3].Slot.EndsMS || len(grant.Members()) != 4 {
		t.Fatal("invalid owner-approved handover schedule", err)
	}
	for i, m := range grant.Members() {
		if m.Slot != r.members[i].Slot || m.Endpoint != r.members[i].Endpoint || hex.EncodeToString(m.Receipt[:]) != receipts[i] {
			t.Fatal("owner approval changed member or receipt", i)
		}
	}

	// Neither legacy commands nor a different evidence commitment can
	// replace this recovery packet, even under the same activation pin.
	r.launchCLI(t, false, r.selection, first.Activation, signed)
	launch(false, first.Activation, original)
	launch(true, first.Activation, signed)
	launch(true, first.Activation, signed)
	inspect(signed, refreshed.Deadline)
	r.checkLaunchDesktop(t, "committed", refreshed.Deadline-40)
	a.crash(t)
	b.stop(t)
	c.stop(t)
	d.stop(t)

	// Resolve a lost commit reply with only A online. Restart must clear
	// the transient proof counts but preserve the exact signed decision.
	a.start(t, r.args, r.listen, "")
	inspect(signed, 0)
	r.launchCLI(t, false, r.selection, first.Activation, signed)
	launch(false, "", nil)
	launch(false, first.Activation, original)
	launch(true, first.Activation, signed)
	inspect(signed, 0)
	a.stop(t)

	// Resume must check the exact signed evidence under the profile lock,
	// even when an older approval has the same schedule digest.
	profile, key := readerProfile(t)
	contacts := []p2p.Contact{a.contact, b.contact, c.contact, d.contact}
	resume := func(approval []byte, want bool) {
		t.Helper()
		listing := p2p.PaperListing{Release: r.f.envelope, Activation: approval, Contacts: contacts}
		args := a.resumeFlags(t, listing, digest, key, "", r.selection, want)
		args = append(args, "--resume-clock-error-ms", "40")
		denial := ""
		if !want {
			denial = "provider_resume_unavailable"
		}
		a.start(t, args, r.listen, denial)
	}
	resume(original, false)
	resume(signed, true)
	inspect(signed, 0)
	r.checkLaunchDesktop(t, "committed", 0)
	client := openNode(t, profile)
	pin := r.f.pin
	host, err := p2p.Start(t.Context(), client.id, p2p.Config{Network: pin.Network, Enabled: true, OutboundOnly: true, Invited: []ed25519.PublicKey{a.key}})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	req := p2p.PaperRequest{Agent: pin.Agent, Release: pin.Digest, Generation: pin.Generation, Activation: digest,
		Endpoint: r.members[0].Endpoint, Route: "search", Input: []byte("search")}
	got, err := host.QueryPaper(t.Context(), a.contact, req)
	if err != nil || string(got) != "p002\np003" {
		t.Fatal("hybrid failed after handover commit", err)
	}
	requesterCLI(t, a.profile, true, "cancel", r.dep)
	if _, err := host.QueryPaper(t.Context(), a.contact, req); err == nil {
		t.Fatal("canceled hybrid still serving")
	}
	a.stop(t)
	resume(signed, false)
}
