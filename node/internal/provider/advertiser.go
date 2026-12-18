//go:build darwin || linux

package provider

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/scheduler"
)

// New needs no author credential. The daemon owns the runtime observation
// source and scheduler. Neither can be supplied by a remote request.
func New(c Config, id *peer.Identity, capacity *scheduler.Scheduler, now func() time.Time) (*Advertiser, error) {
	if !records.ValidNetwork(c.Network) || !records.ValidIssuer(id.Public()) || now == nil ||
		(c.Mode != Personal && !c.Mode.CanProvide()) || c.LocalOnly && c.Mode != Hybrid ||
		c.Mode.CanProvide() && (capacity == nil || !c.Terms.Valid()) {
		return nil, ErrConfig
	}
	return &Advertiser{config: c, identity: id, capacity: capacity, now: now}, nil
}

func (a *Advertiser) Mode() Mode {
	if a == nil {
		return Personal
	}
	return a.config.Mode
}

func (a *Advertiser) Matches(network string, identity *peer.Identity) bool {
	return a != nil && a.config.Network == network && a.identity == identity
}

// Dates are evaluated against both monotonic and wall time. A host waking
// from suspension must refresh observations before it can advertise again.
func (a *Advertiser) window(status RuntimeStatus, telemetryEnd time.Time) (int64, int64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if now.Before(a.last) || now.UnixMilli() <= 0 || now.Round(0).Before(a.last.Round(0)) {
		return 0, 0, ErrUnavailable
	}
	a.last = now
	observed := status.ObservedAt
	if !status.Qualified || !status.Isolated || !status.Ready || !validObservation(observed, now) ||
		a.installation != nil && a.installation.status(a.config.Terms) != status ||
		!telemetryEnd.After(now) || telemetryEnd.Sub(now) > scheduler.SampleTTL {
		return 0, 0, ErrUnavailable
	}
	end := min(telemetryEnd.UnixMilli(), observed.Add(peer.MaxOfferTTL).UnixMilli())
	if !a.config.OfferUntil.IsZero() {
		end = min(end, a.config.OfferUntil.UnixMilli())
	}
	if end <= now.UnixMilli() {
		return 0, 0, ErrUnavailable
	}
	return now.UnixMilli(), end, nil
}

// SetOffering lets the daemon withhold hints during startup and drain.
// Enabling the gate never overrides qualification or capacity checks.
func (a *Advertiser) SetOffering(enabled bool) { a.withheld.Store(!enabled) }

// Issue answers one challenge from an authenticated requester. Nothing here
// reserves capacity. A subsequent lease must recheck the runtime and scheduler.
func (a *Advertiser) Issue(ctx context.Context, requester ed25519.PublicKey, nonce [32]byte) (SignedOffer, error) {
	var zero SignedOffer
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if !a.Mode().CanProvide() || a.withheld.Load() || a.config.Runtime == nil || !records.ValidIssuer(requester) || nonce == [32]byte{} {
		return zero, ErrUnavailable
	}
	public := a.identity.Public()
	if len(public) != 32 || a.Mode() == ProviderOnly && bytes.Equal(public, requester) ||
		a.config.LocalOnly && !bytes.Equal(public, requester) {
		return zero, ErrUnavailable
	}
	unlock, err := a.GuardInstallation()
	if err != nil {
		return zero, err
	}
	defer unlock()
	status := a.config.Runtime(a.config.Terms)
	available, telemetryEnd := a.capacity.Remaining()
	from, end, err := a.window(status, telemetryEnd)
	if err != nil {
		return zero, err
	}
	if a.installation != nil {
		available, err = PaperCapacity(available)
		if err != nil {
			return zero, err
		}
	}
	o := Offer{
		Network: a.config.Network, Provider: [32]byte(public), Requester: [32]byte(requester), Nonce: nonce,
		IssuedMS: from, ExpiresMS: end, Terms: a.config.Terms,
		Interface: "moltbunker:runtime/agent@0.1.0", Role: "stateless", Privacy: "public", ProviderClass: "interruptible",
		Capacity: peer.OfferCapacity{MaxJobs: available.MaxJobs, MemoryBytes: available.MemoryBytes,
			StorageBytes: available.StorageBytes, TrafficBytesPerSecond: available.TrafficBytesPerSecond},
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	raw, err := a.identity.SignOffer(o)
	if err != nil {
		return zero, ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if a.withheld.Load() {
		return zero, ErrUnavailable
	}
	return SignedOffer{Offer: o, Envelope: raw}, nil
}

// Local requests an offer for a colocated author on a hybrid node.
func (a *Advertiser) Local(ctx context.Context) (SignedOffer, error) {
	if a.Mode() != Hybrid {
		return SignedOffer{}, ErrUnavailable
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return SignedOffer{}, err
	}
	return a.Issue(ctx, a.identity.Public(), nonce)
}

func Verify(raw []byte, network string, expected, requester ed25519.PublicKey, nonce [32]byte, now time.Time) (SignedOffer, error) {
	if len(raw) > peer.MaxOfferBytes {
		return SignedOffer{}, records.ErrEncoding
	}
	signed := bytes.Clone(raw)
	o, err := peer.VerifyOffer(signed, network, expected, requester, nonce, now)
	if err != nil {
		return SignedOffer{}, err
	}
	return SignedOffer{Offer: o, Envelope: signed}, nil
}
