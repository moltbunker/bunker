//go:build darwin || linux

package peer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"math"
	"regexp"
	"time"

	"bunker.local/node/internal/records"
)

var (
	leaseToken      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	leaseDeployment = regexp.MustCompile(`^dep-[0-9a-f]{32}$`)
)

func (s LeaseSlot) Valid() bool {
	terms := OfferTerms{Limits: s.Limits, WorkerMemoryBytes: s.WorkerMemoryBytes, RetentionSeconds: 86400}
	return records.ValidNetwork(s.Network) && records.ValidIssuer(s.Provider[:]) && records.ValidIssuer(s.Requester[:]) &&
		s.Agent != [32]byte{} && s.Release != [32]byte{} && leaseDeployment.MatchString(s.Deployment) &&
		leaseToken.MatchString(s.ID) && leaseToken.MatchString(s.Job) && s.Slot >= 1 && s.Slot <= 64 &&
		s.Generation >= 1 && s.Generation <= math.MaxInt64 && s.StartsMS > 0 && s.EndsMS > s.StartsMS && s.EndsMS-s.StartsMS <= 86400000 &&
		terms.Valid() && s.WorkerMemoryBytes <= 1<<40/uint64(s.Limits.ParallelEvents) &&
		s.StorageBytes > 0 && s.StorageBytes <= 1<<50 && s.TrafficBytesPerSecond > 0 && s.TrafficBytesPerSecond <= 1<<40 &&
		s.Privacy == "public" && s.MaxSpendMicrounits == 0 && s.Cancellation == ReleaseRule
}

// Matches compares the mandatory execution ceilings and retention horizon
// against the offered profile. Capacity is committed from acceptance through
// the exclusive end, including any prefetch interval before the serving start.
func (s LeaseSlot) Matches(o ResourceOffer, at time.Time) bool {
	if !s.Valid() || !o.valid() || s.Network != o.Network || s.Requester != o.Requester || s.Provider != o.Provider ||
		at.UnixMilli() < o.IssuedMS || at.UnixMilli() >= o.ExpiresMS || at.UnixMilli() >= s.EndsMS {
		return false
	}
	l, max := s.Limits, o.Terms.Limits
	retainMS := int64(o.Terms.RetentionSeconds) * 1000
	return s.EndsMS-min(at.UnixMilli(), s.StartsMS) <= retainMS && s.Privacy == o.Privacy &&
		l.InputBytes <= max.InputBytes && l.ReplyBytes <= max.ReplyBytes && l.WasmMemoryBytes <= max.WasmMemoryBytes &&
		l.FuelPerEvent <= max.FuelPerEvent && l.WallMS <= max.WallMS && l.ParallelEvents <= max.ParallelEvents &&
		s.WorkerMemoryBytes == o.Terms.WorkerMemoryBytes && l.ParallelEvents <= o.Capacity.MaxJobs &&
		s.WorkerMemoryBytes <= o.Capacity.MemoryBytes/uint64(l.ParallelEvents) &&
		s.StorageBytes <= o.Capacity.StorageBytes && s.TrafficBytesPerSecond <= o.Capacity.TrafficBytesPerSecond
}

func (id *Identity) ProposeLease(s LeaseSlot, offer []byte, nonce [32]byte, now time.Time) ([]byte, error) {
	if !s.Valid() || !bytes.Equal(id.Public(), s.Requester[:]) || len(offer) > MaxOfferBytes {
		return nil, ErrLease
	}
	o, err := VerifyOffer(offer, s.Network, s.Provider[:], s.Requester[:], nonce, now)
	if err != nil || !s.Matches(o, now) {
		return nil, ErrLease
	}
	r := LeaseRequest{requestLeaseDomain, 1, s, sha256.Sum256(offer), offer, nonce}
	raw, err := records.Canonical(r)
	if err != nil {
		return nil, err
	}
	id.state.mu.Lock()
	defer id.state.mu.Unlock()
	if id.state.private == nil {
		return nil, ErrLease
	}
	return records.Seal(id.state.private, raw)
}

// OpenLeaseRequest authenticates the requester only. The receiver must
// independently pin the exact slot and verify the offer at acceptance time.
func OpenLeaseRequest(raw []byte, requester ed25519.PublicKey) (LeaseRequest, error) {
	var zero LeaseRequest
	if len(raw) == 0 || len(raw) > MaxProposalBytes {
		return zero, ErrLease
	}
	r, err := records.OpenTyped[LeaseRequest](raw, requester)
	if err != nil || r.Domain != requestLeaseDomain || r.Major != 1 || !r.Slot.Valid() ||
		!bytes.Equal(r.Slot.Requester[:], requester) || r.Nonce == [32]byte{} ||
		len(r.Offer) == 0 || len(r.Offer) > MaxOfferBytes || sha256.Sum256(r.Offer) != r.OfferHash {
		return zero, ErrLease
	}
	return r, nil
}

func (r LeaseRequest) VerifyAt(expected LeaseSlot, now time.Time) (ResourceOffer, error) {
	if r.Slot != expected {
		return ResourceOffer{}, ErrLease
	}
	o, err := VerifyOffer(r.Offer, expected.Network, expected.Provider[:], expected.Requester[:], r.Nonce, now)
	if err != nil || !expected.Matches(o, now) {
		return ResourceOffer{}, ErrLease
	}
	return o, nil
}

func receiptFor(s LeaseSlot, raw []byte, accepted int64) LeaseReceipt {
	return LeaseReceipt{receiptDomain, 1, s.Network, s.Provider, s.Requester, s.ID, sha256.Sum256(raw), accepted}
}

// AcceptLease countersigns only a verified requester proposal matching the
// local pin. Withhold the bytes until the durable reservation has committed.
func (id *Identity) AcceptLease(expected LeaseSlot, proposal []byte, now time.Time) ([]byte, error) {
	if !bytes.Equal(id.Public(), expected.Provider[:]) {
		return nil, ErrLease
	}
	r, err := OpenLeaseRequest(proposal, expected.Requester[:])
	if err != nil {
		return nil, err
	}
	if _, err := r.VerifyAt(expected, now); err != nil {
		return nil, err
	}
	raw, err := records.Canonical(receiptFor(expected, proposal, now.UnixMilli()))
	if err != nil {
		return nil, err
	}
	id.state.mu.Lock()
	defer id.state.mu.Unlock()
	if id.state.private == nil {
		return nil, ErrLease
	}
	return records.Seal(id.state.private, raw)
}

// VerifyLease verifies the historical offer at the exact signed acceptance
// time. A valid retry outlives the short offer, never the agreed lease.
func VerifyLease(expected LeaseSlot, proposal, receipt []byte, now time.Time) (LeaseReceipt, error) {
	var zero LeaseReceipt
	if len(receipt) == 0 || len(receipt) > MaxReceiptBytes || !expected.Valid() || now.UnixMilli() >= expected.EndsMS {
		return zero, ErrLease
	}
	r, err := OpenLeaseRequest(proposal, expected.Requester[:])
	if err != nil {
		return zero, err
	}
	ack, err := records.OpenTyped[LeaseReceipt](receipt, expected.Provider[:])
	if err != nil || ack != receiptFor(expected, proposal, ack.AcceptedMS) || ack.AcceptedMS > now.UnixMilli() {
		return zero, ErrLease
	}
	if _, err := r.VerifyAt(expected, time.UnixMilli(ack.AcceptedMS)); err != nil {
		return zero, err
	}
	return ack, nil
}
