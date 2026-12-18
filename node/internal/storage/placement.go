//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage/statedb"
)

// LockPlacement persists the original CLI principal's exact selection before
// any reservation. A fingerprint is sufficient to replay Deploy, but a new
// decision requires the original, still-valid owner approval. Locking never
// installs or advances the trust checkpoint.
func (s *Store) LockPlacement(ctx context.Context, caller, deployment string, v release.Verified, planApproval []byte, members [3]routing.SelectionMember) ([32]byte, error) {
	return s.lockSelection(ctx, caller, deployment, v, planApproval, members[:])
}

// LockHandover reserves four distinct selection ordinals, including the
// future replacement in slot one. No lease can be requested by this call.
func (s *Store) LockHandover(ctx context.Context, caller, deployment string, v release.Verified, planApproval []byte, members [4]routing.SelectionMember) ([32]byte, error) {
	return s.lockSelection(ctx, caller, deployment, v, planApproval, members[:])
}

func selectionDigest(v release.Verified, deployment string, members []routing.SelectionMember) ([32]byte, error) {
	switch len(members) {
	case 3:
		return routing.SelectPlacement(v, deployment, [3]routing.SelectionMember(members))
	case 4:
		return routing.SelectHandover(v, deployment, [4]routing.SelectionMember(members))
	default:
		return [32]byte{}, ErrIntentInvalid
	}
}

func (s *Store) lockSelection(ctx context.Context, caller, deployment string, v release.Verified, planApproval []byte, members []routing.SelectionMember) ([32]byte, error) {
	var zero [32]byte
	if s == nil || s.db == nil || len(planApproval) == 0 || len(planApproval) > 4096 {
		return zero, ErrIntentInvalid
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	digest, err := selectionDigest(v, deployment, members)
	if err != nil {
		return zero, ErrIntentInvalid
	}
	pin := v.Pin()
	raw, err := records.Canonical(members)
	if err != nil || len(raw) > 8192 {
		return zero, ErrIntentInvalid
	}
	approval := bytes.Clone(planApproval)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err = s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		i, err := byDeployment(ctx, q, caller, deployment)
		if err != nil {
			return Intent{}, err
		}
		if i.Phase != IntentPending || i.Digest != v.PlanDigest() {
			return Intent{}, ErrIntentConflict
		}
		prior, err := q.GetSelection(ctx, deployment)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if err := mutablePlacement(ctx, q, deployment); err != nil {
				return Intent{}, err
			}
			count, err := q.CountRequesterLeases(ctx, deployment)
			if err != nil {
				return Intent{}, err
			}
			if len(i.Leases) != 0 || count != 0 {
				return Intent{}, ErrIntentConflict
			}
		case err != nil:
			return Intent{}, fmt.Errorf("read placement selection: %w", err)
		case !bytes.Equal(prior.Digest, digest[:]) || !bytes.Equal(prior.Members, raw) || !bytes.Equal(prior.Owner, pin.Owner[:]) || !bytes.Equal(prior.PlanApproval, approval):
			return Intent{}, ErrIntentConflict
		}
		if _, err := selectionHead(ctx, q, v); err != nil {
			return Intent{}, err
		}
		now := time.Now()
		pins, err := readControlPins(ctx, q)
		if err != nil {
			return Intent{}, err
		}
		if !cliPrincipal(pins, i.caller) || !matchesApproval(i, approval, pin, now) || v.Valid(pin, now) != nil {
			return Intent{}, ErrIntentConflict
		}
		local, err := q.GetPeerPin(ctx)
		if err != nil || !bytes.Equal(local, members[0].Slot.Requester[:]) {
			return Intent{}, ErrIntentConflict
		}
		if err := advanceSelectionClock(ctx, q, now); err != nil {
			return Intent{}, err
		}
		written, err := q.SaveSelection(ctx, statedb.SaveSelectionParams{DeploymentID: i.ID, Digest: digest[:], Owner: pin.Owner[:], PlanApproval: approval, Members: raw})
		if err != nil {
			return Intent{}, fmt.Errorf("save placement: %w", err)
		}
		if (prior.DeploymentID == "" && written != 1) || (prior.DeploymentID != "" && written != 0) {
			return Intent{}, ErrState
		}
		if written == 1 {
			for j, m := range members {
				used, err := q.LeaseIDUsed(ctx, m.Slot.ID)
				if err != nil {
					return Intent{}, fmt.Errorf("read prior lease ID: %w", err)
				}
				if used != 0 {
					return Intent{}, ErrIntentConflict
				}
				n, err := q.ClaimSelectionSlot(ctx, statedb.ClaimSelectionSlotParams{DeploymentID: i.ID, LeaseID: m.Slot.ID, Ordinal: int64(j + 1)})
				if err != nil {
					return Intent{}, fmt.Errorf("claim placement slot: %w", err)
				}
				if n != 1 {
					return Intent{}, ErrIntentConflict
				}
			}
		}
		if err := checkSelectionSlots(ctx, q, i.ID, members); err != nil {
			return Intent{}, err
		}
		saved, err := q.GetSelection(ctx, deployment)
		if err != nil || !bytes.Equal(saved.Digest, digest[:]) || !bytes.Equal(saved.Members, raw) ||
			!bytes.Equal(saved.Owner, pin.Owner[:]) || !bytes.Equal(saved.PlanApproval, approval) {
			return Intent{}, ErrState
		}
		end := time.Now()
		if end.UnixMilli() < now.UnixMilli() || v.Valid(pin, end) != nil {
			return Intent{}, ErrIntentConflict
		}
		if err := checkSelectionWindow(i, approval, pin, members, end); err != nil {
			return Intent{}, err
		}
		// Check at the end of the writer transaction. A request can wait
		// for SQLite past its last opportunity to issue a new schedule.
		// An exact retry is reading a decision already made.
		if written == 1 && len(members) == 4 {
			nowMS := time.Now().UnixMilli()
			// Until the requester supplies its actual bound, test the
			// smallest supported clock error.
			if nowMS < end.UnixMilli() || !routing.CanIssueHandover([4]routing.SelectionMember(members), nowMS, time.Millisecond) {
				return Intent{}, ErrIntentConflict
			}
		}
		return i, nil
	})
	if err != nil {
		return zero, err
	}
	return digest, nil
}

// A selection can precede release enrollment. An existing checkpoint must
// match the current live head or its immediate authenticated predecessor.
func selectionHead(ctx context.Context, q *statedb.Queries, v release.Verified) (statedb.ReleaseHead, error) {
	p := v.Pin()
	head, err := q.GetReleaseHead(ctx, statedb.GetReleaseHeadParams{Network: p.Network, Agent: p.Agent[:]})
	if errors.Is(err, sql.ErrNoRows) {
		return statedb.ReleaseHead{}, nil
	}
	if err != nil {
		return statedb.ReleaseHead{}, fmt.Errorf("read placement release head: %w", err)
	}
	if !bytes.Equal(head.Owner, p.Owner[:]) || head.Generation < 1 {
		return statedb.ReleaseHead{}, ErrIntentConflict
	}
	previous := v.Previous()
	switch {
	case head.Generation == int64(p.Generation) && bytes.Equal(head.Digest, p.Digest[:]) && head.Revoked == 0:
	case head.Generation == int64(p.Generation)-1 && bytes.Equal(head.Digest, previous[:]):
	default:
		return statedb.ReleaseHead{}, ErrIntentConflict
	}
	return head, nil
}

func checkSelectionWindow(i Intent, approval []byte, pin release.Pin, members []routing.SelectionMember, now time.Time) error {
	until, err := records.PlanExpiry(approval, pin.Owner[:], pin.Network, i.Digest, now)
	if err != nil {
		return ErrIntentConflict
	}
	for _, m := range members {
		if now.UnixMilli() >= m.Slot.EndsMS || m.Slot.StartsMS/1000 >= until {
			return ErrIntentConflict
		}
	}
	return nil
}

func cliPrincipal(pins ControlPins, caller string) bool {
	return pins.valid() && caller == "cli-"+hex.EncodeToString(pins.CLI[:])
}

func checkSelectionSlots(ctx context.Context, q *statedb.Queries, deployment string, members []routing.SelectionMember) error {
	slots, err := q.SelectionSlots(ctx, deployment)
	if err != nil {
		return fmt.Errorf("read placement slots: %w", err)
	}
	if len(slots) != len(members) {
		return ErrState
	}
	for i, m := range members {
		if slots[i].Ordinal != int64(i+1) || slots[i].LeaseID != m.Slot.ID {
			return ErrState
		}
	}
	return nil
}

func matchesApproval(i Intent, approval []byte, pin release.Pin, now time.Time) bool {
	hash := sha256.Sum256(approval)
	return len(approval) > 0 && len(approval) <= 4096 && hex.EncodeToString(hash[:]) == i.approvalID &&
		records.VerifyPlan(approval, pin.Owner[:], pin.Network, i.Digest, now) == nil
}

func advanceSelectionClock(ctx context.Context, q *statedb.Queries, now time.Time) error {
	n, err := q.AdvanceLeaseClock(ctx, now.UnixMilli())
	if err != nil {
		return fmt.Errorf("observe placement clock: %w", err)
	}
	if n != 1 {
		return ErrLeaseClock
	}
	return nil
}

// Legacy unpaired journals can contain internal lease records. Once control
// credentials are enrolled every new proposal must have a matching lock.
func loadSelection(ctx context.Context, q *statedb.Queries, i Intent) (*lockedPlacement, error) {
	pins, err := readControlPins(ctx, q)
	if err != nil {
		return nil, err
	}
	row, err := q.GetSelection(ctx, i.ID)
	if errors.Is(err, sql.ErrNoRows) {
		if pins == (ControlPins{}) && !strings.HasPrefix(i.caller, "cli-") {
			return nil, nil
		}
		return nil, ErrIntentConflict
	}
	if err != nil {
		return nil, fmt.Errorf("read placement: %w", err)
	}
	if len(row.PlanApproval) == 0 || len(row.PlanApproval) > 4096 {
		return nil, ErrState
	}
	hash := sha256.Sum256(row.PlanApproval)
	if !cliPrincipal(pins, i.caller) || len(row.Digest) != 32 || len(row.Owner) != 32 || len(row.Members) > 8192 ||
		hex.EncodeToString(hash[:]) != i.approvalID {
		return nil, ErrState
	}
	members, err := records.DecodeUnsigned[[]routing.SelectionMember](row.Members)
	if err != nil || len(members) != 3 && len(members) != 4 {
		return nil, ErrState
	}
	local, err := q.GetPeerPin(ctx)
	if err != nil {
		return nil, ErrState
	}
	first := members[0].Slot
	pin := release.Pin{Network: first.Network, Owner: [32]byte(row.Owner), Agent: first.Agent, Generation: first.Generation, Digest: first.Release}
	digest := [32]byte(row.Digest)
	matches := false
	if len(members) == 3 {
		matches = routing.MatchesSelection(digest, pin, i.Digest, i.ID, [3]routing.SelectionMember(members))
	} else {
		matches = routing.MatchesHandoverSelection(digest, pin, i.Digest, i.ID, [4]routing.SelectionMember(members))
	}
	if !bytes.Equal(local, first.Requester[:]) || !matches {
		return nil, ErrState
	}
	if err := checkSelectionSlots(ctx, q, i.ID, members); err != nil {
		return nil, err
	}
	return &lockedPlacement{pin: pin, digest: [32]byte(row.Digest), members: members, approval: row.PlanApproval}, nil
}

func readSelection(ctx context.Context, q *statedb.Queries, i Intent, live bool) ([]routing.SelectionMember, error) {
	locked, err := loadSelection(ctx, q, i)
	if err != nil || locked == nil {
		return nil, err
	}
	pin, members := locked.pin, locked.members
	if err := matchRelease(ctx, q, pin, false, nil); err != nil {
		return nil, err
	}
	// Plan authority governs new work through the first launch commit. A
	// booked lease under a committed activation has its own signed deadline.
	// Historical readers still verify the signed grant at the use site.
	if !live {
		signed, err := q.GetLaunch(ctx, i.ID)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			live = true
		case err != nil || len(signed) == 0 || len(signed) > routing.MaxEnvelope:
			return nil, ErrState
		default:
			proposal, err := q.GetLaunchProposal(ctx, i.ID)
			if err != nil || len(proposal.Digest) != 32 || sha256.Sum256(proposal.Schedule) != [32]byte(proposal.Digest) {
				return nil, ErrState
			}
			digest := [32]byte(proposal.Digest)
			clock, err := q.SelectionClock(ctx)
			if err != nil || time.Now().UnixMilli() < clock {
				return nil, ErrLeaseClock
			}
			if len(i.Leases) != len(members) {
				return nil, ErrState
			}
			var receipts [4][32]byte
			for j, m := range members {
				lease, err := q.GetRequesterLease(ctx, statedb.GetRequesterLeaseParams{DeploymentID: i.ID, LeaseID: m.Slot.ID})
				if err != nil || len(lease.Receipt) == 0 || len(lease.Receipt) > peer.MaxReceiptBytes || !slices.Contains(i.Leases, m.Slot.ID) {
					return nil, ErrState
				}
				receipts[j] = sha256.Sum256(lease.Receipt)
			}
			var matches bool
			if len(members) == 3 {
				matches = routing.MatchesSelectedLaunch(pin, i.Digest, i.ID, [3]routing.SelectionMember(members), [3][32]byte(receipts[:3]), digest, signed, time.Now())
			} else {
				matches = routing.MatchesSelectedHandover(pin, i.Digest, i.ID, [4]routing.SelectionMember(members), receipts, digest, signed, time.Now())
			}
			if !matches {
				return nil, ErrState
			}
			if err := matchRelease(ctx, q, pin, false, &digest); err != nil {
				return nil, err
			}
		}
	}
	if live {
		now := time.Now()
		if err := checkSelectionWindow(i, locked.approval, pin, members, now); err != nil {
			return nil, err
		}
		if err := advanceSelectionClock(ctx, q, now); err != nil {
			return nil, err
		}
	}
	return members, nil
}

// Verify a proposal before storing, resending or confirming it. A lookup
// from a serving source is read-only and has no dial target.
func checkSelectionLease(ctx context.Context, q *statedb.Queries, i Intent, k LeaseIntent, proposal, receipt []byte, lookup bool) error {
	historical := lookup && k.Endpoint == [32]byte{} && len(receipt) != 0
	members, err := readSelection(ctx, q, i, !historical)
	if err != nil || members == nil {
		return err
	}
	for _, m := range members {
		if m.Slot.ID != k.LeaseID {
			continue
		}
		if k.Endpoint != m.Endpoint && !historical {
			return ErrIntentConflict
		}
		r, err := peer.OpenLeaseRequest(proposal, m.Slot.Requester[:])
		if err != nil || r.Slot != m.Slot {
			return ErrIntentConflict
		}
		if len(receipt) > 0 {
			if _, err := peer.VerifyLease(m.Slot, proposal, receipt, time.Now()); err != nil {
				return ErrIntentConflict
			}
		}
		return nil
	}
	return ErrIntentConflict
}
