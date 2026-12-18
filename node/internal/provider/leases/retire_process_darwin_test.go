//go:build integration && darwin && cgo

package leases

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"

	"bunker.local/node/internal/p2p"
)

// Exercise both owner decisions before a requester has committed anything.
// The three daemons and the local cleanup commands use only public records.
func TestDaemonRetire(t *testing.T) {
	for _, activateFirst := range []bool{false, true} {
		r := newRequesterScenario(t, false)
		receipts := r.a.reserveCLI(t, r.dep, r.selection, true)
		r.b.awaitStaged(t)
		r.c.awaitStaged(t)
		proposal := r.launchCLI(t, true, r.selection, "", nil)
		view := requesterCLI(t, r.a.profile, true, "inspect", r.dep)
		if proposal.RecoveryOnly || view.Phase != "pending" || view.LaunchState != "prepared" ||
			view.Activation != proposal.Activation || view.Revision != "4" || view.LaunchApproval != "" {
			t.Fatal("expected a fresh prepared launch without owner approval")
		}
		packet, err := hex.DecodeString(proposal.Packet)
		if err != nil {
			t.Fatal("malformed evidence")
		}
		var digest [32]byte
		if n, err := hex.Decode(digest[:], []byte(proposal.Activation)); err != nil || n != len(digest) {
			t.Fatal("malformed activation digest")
		}
		if activateFirst {
			// Lose the owner reply. No local activation pin exists on any
			// node, yet the issued schedule must rule out retirement.
			r.approve(true, digest, packet)
			r.f.retire(false)
			r.closeOwner()
			r.a.stop(t)
			r.b.stop(t)
			r.c.stop(t)
			r.b.stagingDecision(t, r.members[1].Slot, receipts[1], "staging_decision_unavailable", false)
			continue
		}

		certificate := r.f.retire(true)
		r.approve(false, digest, packet)
		// A valid retirement cannot be used to commit the pending launch.
		r.launchCLI(t, false, r.selection, proposal.Activation, certificate)
		if time.Now().UnixMilli() >= proposal.Deadline {
			t.Fatal("expired evidence could mask an incorrect retirement decision")
		}
		if !bytes.Equal(certificate, r.f.retire(true)) {
			t.Fatal("owner lost the retirement decision on retry")
		}
		r.closeOwner()
		checkRetiredPlacement(t, r, digest, receipts, certificate)
	}
}

func checkRetiredPlacement(t *testing.T, r requesterScenario, digest [32]byte, receipts [3]string, certificate []byte) {
	t.Helper()
	const denied = "staging_decision_unavailable"
	altered := bytes.Clone(certificate)
	altered[len(altered)-1] ^= 1
	r.a.stagingCommand(t, r.members[0].Slot, receipts[0], certificate, "profile_locked", false)
	_, reader := readerProfile(t)
	listing := p2p.PaperListing{
		Release: r.f.envelope, Activation: certificate,
		Contacts: []p2p.Contact{r.a.contact, r.b.contact, r.c.contact},
	}
	for i, s := range []*stageProcess{r.a, r.b, r.c} {
		slot := r.members[i].Slot
		receipt := receipts[i]
		// Finishing one local operation cannot free either other hold.
		checkProviderActivity(t, s.dir, s.profile, s.generation, "STATE_READY", 2)
		s.stop(t)
		if i != 0 {
			s.stagingDecision(t, slot, receipt, denied, false)
		}
		s.stagingCommand(t, slot, "", altered, denied, false)
		s.stagingCommand(t, slot, receipt, altered, denied, false)
		s.stagingCommand(t, slot, receipts[(i+1)%3], certificate, denied, false)
		if got := s.stagingCommand(t, slot, "", certificate, "", false); got != receipt {
			t.Fatal("wrong receipt before retirement", slot.Slot)
		}
		s.stagingCommand(t, slot, receipt, certificate, "", false)
		if got := s.stagingCommand(t, slot, "", certificate, "", true); got != receipt {
			t.Fatal("lost original receipt after retirement", slot.Slot)
		}

		// Neither the old selection nor the signed retirement may be
		// reused to serve. A rejected restart must leave retries possible.
		if i == 0 {
			s.start(t, r.args, r.listen, "requester_unavailable")
			s.serveWithSelection(t, listing, digest, reader, "", r.selection, false)
		} else {
			s.tryStage(t, slot, "provider_stage_unavailable")
			s.serve(t, listing, digest, reader, slot.ID, false)
		}
		s.stagingCommand(t, slot, receipt, certificate, "", true)
	}

	r.a.start(t, nil, "", "")
	checkProviderActivity(t, r.a.dir, r.a.profile, r.a.generation, "STATE_READY", 0)
	final := requesterCLI(t, r.a.profile, true, "inspect", r.dep)
	if final.Phase != "cancelled" || final.Revision != "5" || final.Activation != "" ||
		final.LaunchState != "" || final.LaunchApproval != "" || final.Ready == nil ||
		*final.Ready != 0 || final.Retained == nil || *final.Retained != 0 {
		t.Fatal("owner retirement did not leave exactly one terminal cancellation")
	}
	r.a.stop(t)
}
