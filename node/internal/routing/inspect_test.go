//go:build darwin || linux

package routing_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/routing"
)

const (
	acceptMS = issued*1000 + 2_000
	probeMS  = issued*1000 + 21_000
	launchMS = probeMS + 1_000
)

type launchFixture struct {
	packet, approval  []byte
	deployment        string
	selection, digest [32]byte
}

// Construct wire records independently of the decoders. Apply mutations
// before signing and computing dependent commitments so invalid testimony
// is tested even with intact Ed25519 signatures and matching hashes.
func launchProof(t *testing.T, edit func(string, int, map[int]any)) launchFixture {
	t.Helper()
	v, s, signed := fixtureWithRelease(t, plan(t), component)
	s.IssuedMS = launchMS
	selection, err := routing.SelectPlacement(v, s.Deployment, selected(s))
	must(t, err)
	componentBytes, err := hex.DecodeString(component)
	must(t, err)
	record := func(stage string, i int, m map[int]any) map[int]any {
		if edit != nil {
			edit(stage, i, m)
		}
		return m
	}
	var evidence [3]map[int]any
	for index, m := range s.Members {
		i := index + 1
		provider := byte(i + 1)
		l := m.Slot
		nonce := [32]byte{byte(i + 30)}
		o := peer.ResourceOffer{
			Network: l.Network, Provider: l.Provider, Requester: l.Requester, Nonce: nonce,
			IssuedMS: l.StartsMS, ExpiresMS: l.StartsMS + 15000,
			Capacity:  peer.OfferCapacity{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: l.StorageBytes, TrafficBytesPerSecond: l.TrafficBytesPerSecond},
			Terms:     peer.OfferTerms{Limits: l.Limits, WorkerMemoryBytes: l.WorkerMemoryBytes, RetentionSeconds: 60},
			Interface: "moltbunker:runtime/agent@0.1.0", Role: "stateless", Privacy: "public", ProviderClass: "interruptible",
		}
		offer := seal(t, provider, canonical(t, record("offer", i, map[int]any{1: "bunker/provider-offer", 2: 1, 3: o})))
		proposal := seal(t, 2, canonical(t, record("proposal", i, map[int]any{
			1: "bunker/lease-request", 2: 1, 3: l, 4: sha256.Sum256(offer), 5: offer, 6: nonce,
		})))
		receipt := seal(t, provider, canonical(t, record("receipt", i, map[int]any{
			1: "bunker/lease-acceptance", 2: 1, 3: l.Network, 4: l.Provider, 5: l.Requester, 6: l.ID, 7: sha256.Sum256(proposal), 8: acceptMS,
		})))
		s.Members[index].Receipt = sha256.Sum256(receipt)
		claim := func(kind string) []byte {
			body := map[int]any{
				1: "bunker/paper-" + kind, 2: 1, 3: sha256.Sum256(canonical(t, l)), 4: sha256.Sum256(receipt), 5: m.Endpoint,
				6: [32]byte{byte(i)}, 7: l.Requester, 8: l.Provider, 9: l.Release, 10: probeMS, 11: probeMS + 15000,
			}
			if kind == "readiness" {
				body[12] = []byte("p002\np003")
			} else {
				body[6], body[12], body[13], body[14] = [32]byte{byte(i + 10)}, componentBytes, 29083, l.EndsMS
			}
			return seal(t, provider, canonical(t, record(kind, i, body)))
		}
		retained := []byte{}
		if i > 1 {
			retained = claim("retention")
		}
		evidence[index] = record("evidence", i, map[int]any{1: proposal, 2: receipt, 3: claim("readiness"), 4: retained})
	}
	schedule := record("schedule", 0, wire(s))
	raw := canonical(t, schedule)
	digest := sha256.Sum256(raw)
	packet := canonical(t, record("packet", 0, map[int]any{1: "bunker/paper-launch", 2: 1, 3: signed, 4: raw, 5: evidence}))
	approval := seal(t, 1, canonical(t, record("approval", 0, map[int]any{1: "bunker/paper-launch-approval", 2: 1, 3: schedule, 4: digest, 5: sha256.Sum256(packet)})))
	return launchFixture{packet, approval, s.Deployment, selection, digest}
}

func (f launchFixture) check(t *testing.T, at int64, want routing.LaunchSummary) {
	t.Helper()
	now := time.UnixMilli(at)
	got, err := routing.InspectLaunchPacket(f.packet, f.deployment, f.selection, f.digest, now)
	if got != want || err != nil {
		t.Fatalf("summary %+v, want %+v (%v)", got, want, err)
	}
	must(t, routing.CheckLaunchApproval(f.approval, f.deployment, f.selection, f.digest, now))
}

func (f launchFixture) denyPacket(t *testing.T, now time.Time) {
	t.Helper()
	if got, err := routing.InspectLaunchPacket(f.packet, f.deployment, f.selection, f.digest, now); !errors.Is(err, routing.ErrInvalid) || got != (routing.LaunchSummary{}) {
		t.Fatalf("invalid packet returned %+v (%v)", got, err)
	}
}

func (f launchFixture) denyApproval(t *testing.T, now time.Time) {
	t.Helper()
	if err := routing.CheckLaunchApproval(f.approval, f.deployment, f.selection, f.digest, now); !errors.Is(err, routing.ErrInvalid) {
		t.Fatal("invalid approval accepted", err)
	}
}

func TestInspectLaunchFreshnessAndRecovery(t *testing.T) {
	f := launchProof(t, nil)
	want := routing.LaunchSummary{Ready: 3, Retained: 2, ValidUntilMS: probeMS + 15000}
	f.check(t, launchMS, want)
	f.check(t, want.ValidUntilMS-1, want)
	f.denyPacket(t, time.UnixMilli(want.ValidUntilMS))
	// The schedule outlives the fresh evidence, but an old signed schedule
	// cannot establish readiness.
	must(t, routing.CheckLaunchApproval(f.approval, f.deployment, f.selection, f.digest, time.UnixMilli(want.ValidUntilMS)))
	for _, at := range []time.Time{time.UnixMilli(launchMS - 1), time.UnixMilli(issued*1000 + 58999), time.Unix(math.MaxInt64, 0)} {
		f.denyPacket(t, at)
		f.denyApproval(t, at)
	}

	for _, kind := range []string{"readiness", "retention"} {
		t.Run(kind, func(t *testing.T) {
			retry := launchProof(t, func(stage string, i int, m map[int]any) {
				if stage == kind && i == 2 {
					m[10], m[11] = launchMS+1, launchMS+15001
				}
				if stage == "evidence" && i == 1 {
					m[3] = []byte{}
				}
			})
			if f.digest != retry.digest || f.selection != retry.selection || bytes.Equal(f.packet, retry.packet) {
				t.Fatal("retry changed pinned placement or retained old proof")
			}
			retry.denyPacket(t, time.UnixMilli(launchMS))
			retry.check(t, launchMS+1, routing.LaunchSummary{Ready: 2, Retained: 2, ValidUntilMS: want.ValidUntilMS, RecoveryOnly: true})
		})
	}
	short := launchProof(t, func(stage string, i int, m map[int]any) {
		if stage == "schedule" {
			m[12] = launchMS + 1
		}
		if stage == "readiness" && i == 1 {
			m[10], m[11] = launchMS, launchMS+15000
		}
	})
	short.check(t, launchMS, routing.LaunchSummary{Ready: 3, Retained: 2, ValidUntilMS: launchMS + 1})
	short.denyPacket(t, time.UnixMilli(launchMS+1))
	short.denyApproval(t, time.UnixMilli(launchMS+1))
}

func TestInspectLaunchConcurrentReaders(t *testing.T) {
	f := launchProof(t, nil)
	packet, approval := bytes.Clone(f.packet), bytes.Clone(f.approval)
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			now := time.UnixMilli(launchMS)
			if got, err := routing.InspectLaunchPacket(f.packet, f.deployment, f.selection, f.digest, now); err != nil || got.Ready != 3 || got.Retained != 2 {
				t.Errorf("concurrent inspection returned %+v (%v)", got, err)
			}
			if err := routing.CheckLaunchApproval(f.approval, f.deployment, f.selection, f.digest, now); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if !bytes.Equal(packet, f.packet) || !bytes.Equal(approval, f.approval) {
		t.Fatal("input mutated")
	}
}

func TestInspectLaunchUntrustedPinsAndMalformedInputs(t *testing.T) {
	f := launchProof(t, nil)
	now := time.UnixMilli(launchMS)
	for _, change := range []func(*launchFixture){
		func(q *launchFixture) { q.deployment = "dep-0123456789abcdef0123456789abcdea" },
		func(q *launchFixture) { q.selection[0]++ },
		func(q *launchFixture) { q.digest[0]++ },
		func(q *launchFixture) { q.digest = q.selection },
		func(q *launchFixture) { q.selection = [32]byte{} },
		func(q *launchFixture) { q.digest = [32]byte{} },
		func(q *launchFixture) { q.packet, q.approval = q.approval, q.packet },
		func(q *launchFixture) { q.packet, q.approval = nil, nil },
		func(q *launchFixture) {
			q.packet, q.approval = make([]byte, 32769), make([]byte, routing.MaxEnvelope+1)
		},
		func(q *launchFixture) {
			q.packet, q.approval = f.packet[:len(f.packet)-1], f.approval[:len(f.approval)-1]
		},
		func(q *launchFixture) {
			q.packet, q.approval = append(bytes.Clone(f.packet), 0), append(bytes.Clone(f.approval), 0)
		},
		func(q *launchFixture) {
			q.packet = append([]byte{0xb8, 5}, f.packet[1:]...)
			q.approval = append([]byte{0x98, 4}, f.approval[1:]...)
		},
		func(q *launchFixture) {
			q.packet, q.approval = bytes.Clone(q.packet), bytes.Clone(q.approval)
			q.packet[len(q.packet)-1] ^= 1
			q.approval[len(q.approval)-1] ^= 1
		},
	} {
		q := f
		change(&q)
		q.denyPacket(t, now)
		q.denyApproval(t, now)
	}
}

func TestInspectLaunchRejectsSignedInvalidClaims(t *testing.T) {
	now := time.UnixMilli(launchMS)
	_, _, otherRelease := fixtureWithRelease(t, plan(t), "1"+component[1:])
	for _, tc := range []struct {
		name, stage string
		member      int
		key         int
		value       any
	}{
		{"wrong domain", "packet", 0, 1, "bunker/paper-activation"},
		{"wrong version", "packet", 0, 2, 2},
		{"unknown key", "packet", 0, 6, 1},
		{"other signed release", "packet", 0, 3, otherRelease},
		{"missing release", "packet", 0, 3, []byte{}},
		{"oversized schedule", "packet", 0, 4, make([]byte, routing.MaxEnvelope-255)},
		{"offer audience", "offer", 2, 3, peer.ResourceOffer{}},
		{"offer digest", "proposal", 1, 4, [32]byte{33}},
		{"offer nonce", "proposal", 2, 6, [32]byte{44}},
		{"proposal hash", "receipt", 3, 7, [32]byte{11}},
		{"expired offer", "receipt", 2, 8, issued*1000 + 15000},
		{"receipt omitted", "evidence", 2, 2, []byte{}},
		{"proposal omitted", "evidence", 1, 1, []byte{}},
		{"local retention", "evidence", 1, 4, []byte{1}},
		{"null retention", "evidence", 1, 4, nil},
		{"null readiness", "evidence", 1, 3, nil},
		{"missing second retention", "evidence", 2, 4, []byte{}},
		{"missing third retention", "evidence", 3, 4, []byte{}},
		{"wrong ready reply", "readiness", 3, 12, []byte("p002")},
		{"response domain", "readiness", 1, 1, "bunker/paper-retention"},
		{"claim wrong slot", "readiness", 1, 3, [32]byte{12}},
		{"claim wrong receipt", "readiness", 1, 4, [32]byte{12}},
		{"claim wrong endpoint", "retention", 3, 5, [32]byte{12}},
		{"zero challenge", "retention", 3, 6, [32]byte{}},
		{"duplicate challenge", "readiness", 3, 6, [32]byte{1}},
		{"challenge reused across kinds", "retention", 3, 6, [32]byte{1}},
		{"longer proof", "readiness", 1, 11, probeMS + 15001},
		{"wrong component", "retention", 3, 12, [32]byte{10}},
		{"wrong length", "retention", 3, 13, 29082},
		{"early retention end", "retention", 3, 14, issued*1000 + 59999},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := launchProof(t, func(stage string, i int, m map[int]any) {
				if stage == tc.stage && i == tc.member {
					m[tc.key] = tc.value
				}
			})
			f.denyPacket(t, now)
		})
	}
	for name, edit := range map[string]func(string, int, map[int]any){
		"one ready": func(stage string, i int, m map[int]any) {
			if stage == "evidence" && i != 1 {
				m[3] = []byte{}
			}
		},
		"tampered release": func(stage string, i int, m map[int]any) {
			if stage == "packet" {
				b := m[3].([]byte)
				b[len(b)-1] ^= 1
			}
		},
		"claim before acceptance": func(stage string, i int, m map[int]any) {
			if stage == "receipt" && i == 3 {
				m[8] = issued*1000 + 12000
			}
			if stage == "retention" && i == 3 {
				m[10], m[11] = issued*1000+11999, issued*1000+26999
			}
		},
		"lease after activation": func(stage string, i int, m map[int]any) {
			if stage == "schedule" {
				m[11] = acceptMS - 1
			}
		},
	} {
		t.Run(name, func(t *testing.T) { launchProof(t, edit).denyPacket(t, now) })
	}
}

func TestCheckLaunchApprovalChecksWholeSchedule(t *testing.T) {
	now := time.UnixMilli(launchMS)
	for name, edit := range map[string]func(map[int]any){
		"domain":           func(m map[int]any) { m[1] = "bunker/paper-launch" },
		"version":          func(m map[int]any) { m[2] = 2 },
		"owner":            func(m map[int]any) { m[4] = pub(9) },
		"plan":             func(m map[int]any) { m[8] = [32]byte{22} },
		"outside leases":   func(m map[int]any) { m[12] = issued*1000 + 60001 },
		"zero receipt":     func(m map[int]any) { m[10].([]map[int]any)[2][2] = [32]byte{} },
		"repeated receipt": func(m map[int]any) { members := m[10].([]map[int]any); members[2][2] = members[1][2] },
		"new endpoint":     func(m map[int]any) { m[10].([]map[int]any)[0][3] = [32]byte{1} },
		"new slot": func(m map[int]any) {
			member := m[10].([]map[int]any)[0]
			l := member[1].(peer.LeaseSlot)
			l.StorageBytes++
			member[1] = l
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := launchProof(t, func(stage string, i int, m map[int]any) {
				if stage == "schedule" {
					edit(m)
				}
			})
			f.denyApproval(t, now)
			f.denyPacket(t, now)
		})
	}
	for key, value := range map[int]any{1: "bunker/paper-launch", 2: 2, 3: nil, 4: [32]byte{32}, 5: [32]byte{}, 6: 1} {
		f := launchProof(t, func(stage string, i int, m map[int]any) {
			if stage == "approval" {
				m[key] = value
			}
		})
		f.denyApproval(t, now)
	}
}

// Even a recomputed, matching pair of digests cannot bypass the fixed
// profile. An approval alone has no release bytes to verify.
func TestCheckLaunchApprovalRejectsImpossiblePlacement(t *testing.T) {
	for name, change := range map[string]func(*peer.LeaseSlot){
		"overlong release":     func(l *peer.LeaseSlot) { l.EndsMS = l.StartsMS + 28800001 },
		"insufficient storage": func(l *peer.LeaseSlot) { l.StorageBytes-- },
		"wrong worker limit":   func(l *peer.LeaseSlot) { l.Limits.WallMS++ },
		"wrong provider":       func(l *peer.LeaseSlot) { l.Provider = pub(2) },
	} {
		t.Run(name, func(t *testing.T) {
			_, s := fixture(t, plan(t), component)
			change(&s.Members[2].Slot)
			p := s.Release
			selection := sha256.Sum256(canonical(t, map[int]any{
				1: "bunker/paper-selection", 2: 1, 3: p.Network, 4: p.Owner, 5: p.Agent, 6: p.Generation, 7: p.Digest, 8: s.Plan, 9: s.Deployment, 10: selected(s),
			}))
			schedule := wire(s)
			f := launchFixture{approval: signedApproval(t, 1, schedule), deployment: s.Deployment, selection: selection, digest: sha256.Sum256(canonical(t, schedule))}
			f.denyApproval(t, time.UnixMilli(s.IssuedMS))
		})
	}
}
