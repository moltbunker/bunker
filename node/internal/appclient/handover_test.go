//go:build darwin || linux

package appclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/runtime/paper"
)

// Independently sign the public wire fields. These commitments and
// simulated responses exercise the client only. No worker runs here.
func signedHandover(t *testing.T, skew time.Duration) (routing.Grant, []p2p.Contact) {
	t.Helper()
	g, cfg := signedReaderSchedule(t, skew, true)
	return g, cfg.Seeds
}

func signedReaderSchedule(t *testing.T, skew time.Duration, handover bool) (routing.Grant, ReaderConfig) {
	t.Helper()
	canonical := func(v any) []byte {
		raw, err := records.Canonical(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{25}, ed25519.SeedSize))
	seal := func(b []byte) []byte {
		signed, err := records.Seal(owner, b)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	pin32 := func(s string) [32]byte {
		raw, err := hex.DecodeString(s)
		if err != nil || len(raw) != 32 {
			t.Fatal("bad commitment", err)
		}
		return [32]byte(raw)
	}
	ctx := t.Context()
	p, _ := checkpointFixture(t)
	plan, err := p.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	issued := now.Unix() - 10
	pin := release.Pin{Network: p.Network.Alias, Owner: [32]byte(owner.Public().(ed25519.PublicKey)), Agent: [32]byte{1}, Generation: 1}
	body := canonical(map[int]any{
		1: "bunker/public-release", 2: 1, 3: pin.Network, 4: pin.Owner, 5: pin.Agent, 6: 1, 7: [32]byte{},
		8: sha256.Sum256(plan), 9: [32]byte{2}, 10: pin32(paper.ComponentSHA256), 11: paper.ComponentBytes,
		12: [][32]byte{
			pin32("8be9f5f16a0c1232495667e9983430b19cc3ea56b0b9172aa22f8f2ba8aac658"),
			pin32("9b698ee10303e93f249a2de63aff4e33a7e95c1ed8eedb4823c7989f80648a26"),
		},
		13: pin32("65c9fd960ee021839410dd1ee57d3eb95ac871484fcb3bac636e61e27f77fd67"),
		14: pin32("f9923512e57fc561b6c830cf74fdf3177b01416732f2532d6785f08e2108cc1e"),
		15: p.Name, 16: p.Network.Protocol, 17: p.Network.PublicRoutes, 18: p.Service.Limits,
		19: issued, 20: issued + 60,
	})
	pin.Digest = sha256.Sum256(body)
	releaseApproval := seal(body)
	v, err := release.Verify(ctx, p, pin, releaseApproval, now)
	if err != nil {
		t.Fatal(err)
	}
	const deployment = "dep-0123456789abcdef0123456789abcdef"
	cut := now.Add(3 * time.Second).UnixMilli()
	start, end := issued*1000, (issued+60)*1000
	version := 1
	contacts := []p2p.Contact{testContact(1), testContact(2), testContact(3)}
	if handover {
		version = 2
		contacts = append(contacts, testContact(4))
	}
	var members []routing.Member
	for i, contact := range contacts {
		l := peer.LeaseSlot{
			Network: pin.Network, Provider: [32]byte(contact.PublicKey), Requester: [32]byte(contacts[0].PublicKey),
			Agent: pin.Agent, Release: pin.Digest, Deployment: deployment, Job: fmt.Sprintf("job-%d", i), ID: fmt.Sprintf("hold-%d", i),
			Slot: uint32(i + 1), Generation: 1, StartsMS: start, EndsMS: end, Limits: v.Limits(), WorkerMemoryBytes: 512 << 20,
			StorageBytes: uint64(v.Size()), TrafficBytesPerSecond: 1 << 20, Privacy: "public", Cancellation: peer.ReleaseRule,
		}
		if handover && i == 0 {
			l.EndsMS = cut
		}
		if i == 3 {
			l.StartsMS, l.Slot = cut, 1
		}
		endpoint, err := p2p.ReadinessEndpoint(pin.Network, contact)
		if err != nil {
			t.Fatal(err)
		}
		members = append(members, routing.Member{Slot: l, Receipt: sha256.Sum256([]byte(l.ID)), Endpoint: endpoint})
	}
	schedule := map[int]any{1: "bunker/paper-activation", 2: version, 3: pin.Network, 4: pin.Owner, 5: pin.Agent, 6: 1, 7: pin.Digest,
		8: v.PlanDigest(), 9: deployment, 10: members, 11: start + 1, 12: end - 1}
	expected := sha256.Sum256(canonical(schedule))
	approval := seal(canonical(map[int]any{1: "bunker/paper-launch-approval", 2: version, 3: schedule, 4: expected, 5: [32]byte{77}}))
	old := discoveryOptions{}
	if _, err := old.recover(ctx, v, expected, approval); handover && !errors.Is(err, routing.ErrInvalid) || !handover && err != nil {
		t.Fatal("unexpected fixed-schedule recovery", err)
	}
	options := discoveryOptions{scheduled: true, skew: skew}
	g, err := options.recover(ctx, v, expected, approval)
	if err != nil || !slices.Equal(g.Members(), members) || g.Uncertainty() != skew {
		t.Fatal("handover recovery", err)
	}
	return g, ReaderConfig{Plan: p, Pin: pin, Activation: expected, ReleaseApproval: releaseApproval, ActivationApproval: approval, Seeds: contacts}
}

type handoverPins struct {
	g       routing.Grant
	revoked bool
}

func (p *handoverPins) PeerPin(context.Context) (ed25519.PublicKey, error) {
	return nil, routing.ErrInvalid
}
func (p *handoverPins) CheckActivation(ctx context.Context, pin release.Pin, activation [32]byte) error {
	if p.revoked || pin != p.g.Release() || activation != p.g.Digest() {
		return release.ErrInvalid
	}
	return ctx.Err()
}

func TestHandoverDiscoveryScope(t *testing.T) {
	g, contacts := signedHandover(t, time.Second)
	for i, seed := range contacts {
		got, err := approvedContacts("research", g.Members(), seed, contacts)
		if err != nil || len(got) != 4 || !bytes.Equal(got[0].PublicKey, seed.PublicKey) {
			t.Fatal("responder not preferred", i, err)
		}
	}
	wrong := slices.Clone(contacts)
	wrong[3] = cloneContact(contacts[3])
	wrong[3].Addrs = wrong[3].Addrs[:1]
	for _, list := range [][]p2p.Contact{contacts[:3], wrong, {contacts[3], contacts[1], contacts[2], contacts[0]}} {
		if got, err := approvedContacts("research", g.Members(), contacts[1], list); got != nil || !errors.Is(err, routing.ErrInvalid) {
			t.Fatal("accepted a different standby")
		}
	}
	p, _ := checkpointFixture(t)
	for _, skew := range []time.Duration{-time.Nanosecond, 24*time.Hour + 1} {
		if _, _, _, err := FetchPinnedWithSkew(t.Context(), &p2p.Host{}, p, g.Release(), g.Digest(), contacts, skew); !errors.Is(err, routing.ErrInvalid) {
			t.Fatal("dialed with an invalid time bound", err)
		}
	}
	if _, _, _, err := FetchPinnedWithSkew(t.Context(), &p2p.Host{}, p, g.Release(), g.Digest(), contacts, time.Second); !errors.Is(err, p2p.ErrDisabled) {
		t.Fatal("rejected fourth seed", err)
	}
}

// Use a virtual clock and a withholding transport to exercise the exact
// boundary without sleeping on the host. A is eligible at dispatch, both
// A and D are ineligible around the cut, then only D can serve slot one.
func TestHandoverDispatch(t *testing.T) {
	for _, test := range []string{"negotiation", "late-data", "late-missing", "revoked", "gap", "expired"} {
		t.Run(test, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g, c := signedHandover(t, time.Second)
				pins := &handoverPins{g: g}
				hints := []p2p.Contact{c[3], c[0], c[1], c[2]}
				var calls []int
				send := func(ctx context.Context, remote p2p.Contact, request p2p.PaperRequest, authorize func(context.Context) error) ([]byte, error) {
					m, ok := memberForContact(g, remote)
					index := slices.Index(g.Members(), m)
					if !ok || index < 0 || g.Check(m, time.Now()) != nil || request.Endpoint != m.Endpoint || request.Activation != g.Digest() {
						t.Fatal("attempt to ineligible contact", index)
					}
					calls = append(calls, index)
					if index == 0 && test == "negotiation" {
						time.Sleep(2 * time.Second)
						if err := authorize(ctx); err == nil {
							t.Fatal("sent at handover")
						}
						return nil, p2p.ErrDenied
					}
					if err := authorize(ctx); err != nil {
						t.Fatal("send refused unexpectedly", err)
					}
					switch index {
					case 0:
						if d, ok := ctx.Deadline(); !ok || !d.Equal(time.Now().Add(2*time.Second)) {
							t.Fatal("deadline exceeded eligibility")
						}
						if test == "revoked" {
							pins.revoked = true
							return []byte("before revocation"), nil
						}
						time.Sleep(2 * time.Second)
						if test == "late-missing" {
							return nil, paper.ErrMissing
						}
						return []byte("stale"), nil
					case 1, 2:
						if test == "gap" {
							return []byte("available"), nil
						}
						time.Sleep(time.Second)
						return nil, p2p.ErrDenied
					default:
						return []byte("standby"), nil
					}
				}
				switch test {
				case "gap":
					time.Sleep(3 * time.Second)
				case "expired":
					time.Sleep(50 * time.Second)
				}
				var read routing.ReadObservation
				out, err := dispatch(t.Context(), pins, g, nil, hints, "document", []byte("p002"), send, &read)
				var queries uint32
				for _, i := range calls {
					queries |= 1 << i
				}
				if read.Queries != queries || err != nil && read.Responder != 0 ||
					err == nil && (len(calls) == 0 || read.Responder != uint32(calls[len(calls)-1]+1)) {
					t.Fatal("incorrect signed member observation", read, calls)
				}
				if !bytes.Equal(hints[0].PublicKey, c[3].PublicKey) {
					t.Fatal("modified caller hints")
				}
				switch test {
				case "gap":
					if err != nil || string(out) != "available" || !slices.Equal(calls, []int{1}) {
						t.Fatal("lost continuous replica", calls, err)
					}
				case "revoked":
					if !errors.Is(err, release.ErrInvalid) || out != nil || !slices.Equal(calls, []int{0}) {
						t.Fatal("returned or repeated a revoked read", calls, err)
					}
				case "expired":
					if !errors.Is(err, routing.ErrInvalid) || out != nil || len(calls) != 0 {
						t.Fatal("expired activation", calls, err)
					}
				default:
					if err != nil || string(out) != "standby" || !slices.Equal(calls, []int{0, 1, 2, 3}) {
						t.Fatal("lost standby or returned stale response", calls, err)
					}
				}
			})
		})
	}
}
