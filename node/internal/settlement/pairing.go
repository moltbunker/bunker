package settlement

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"bunker.local/node/internal/chain/base"
	"golang.org/x/crypto/sha3"
)

var ErrPairing = errors.New("wallet proof or payment approval required")

// Pairing and unsigned proposals are scoped to this daemon boot. Only one
// decision may hold the next sponsorship nonce for this payer at a time.
type pairing struct {
	challenge            string
	expires, pairedUntil time.Time
	proposal             base.Proposal
	call                 base.Call
	target               uint32
	text                 string
}

type proposer interface {
	Proposal(context.Context, base.Call, uint64) (base.Proposal, error)
}

func personalDigest(message string) string {
	h := sha3.NewLegacyKeccak256()
	fmt.Fprintf(h, "\x19Ethereum Signed Message:\n%d%s", len(message), message)
	return "0x" + hex.EncodeToString(h.Sum(nil))
}

func (w *Wallet) paired() bool {
	return w.cfg.Sponsor != "" && time.Now().Before(w.session.pairedUntil)
}

func (w *Wallet) sessionRequest(q Request) (Result, error) {
	c := w.cfg
	r := Result{Summary: base.Summary{Deposited: "0", Spent: "0", Refunded: "0"}, Cost: "0", Payer: c.Payer, Token: c.Token, Escrow: c.Escrow}
	if q.Action == "balance" {
		return r, nil
	}
	if c.Sponsor == "" {
		return Result{}, ErrPairing
	}
	now := time.Now()
	s := &w.session
	switch q.Action {
	case "challenge":
		var challenge [32]byte
		if _, err := rand.Read(challenge[:]); err != nil {
			return Result{}, ErrPairing
		}
		*s = pairing{expires: now.Add(3 * time.Minute)}
		scope := sha256.Sum256([]byte("bunker/local-wallet/v1\x00" + w.path))
		r.Decision = fmt.Sprintf("Bunker-local-pair-v1:31337:%s:%s:%s:%s:%s:0x%x:0x%x:%d", c.Payer, c.Genesis, c.Token, c.Escrow, c.Sponsor, scope, challenge, s.expires.Unix())
		r.Digest = personalDigest(r.Decision)
		s.challenge = r.Digest
	case "pair":
		if s.challenge == "" || !now.Before(s.expires) {
			return Result{}, ErrPairing
		}
		who, err := base.RecoverAddress(s.challenge, q.Signature)
		*s = pairing{}
		if err != nil || who != c.Payer || q.PermitSignature != "" {
			return Result{}, ErrPairing
		}
		s.pairedUntil = now.Add(15 * time.Minute)
	case "disconnect":
		*s = pairing{}
	case "authorize":
		if !w.paired() || !now.Before(s.expires) || s.text == "" || s.call.Authorization.Signature != "" {
			return Result{}, ErrPairing
		}
		signed := s.call
		signed.Authorization = base.Authorization{Nonce: s.proposal.Nonce, PermitNonce: s.proposal.PermitNonce, Deadline: s.proposal.Deadline, Signature: q.Signature, PermitSignature: q.PermitSignature}
		if err := base.VerifyProposal(c, signed); err != nil {
			return Result{}, ErrPairing
		}
		s.call = signed
	default:
		return Result{}, ErrState
	}
	return r, nil
}

// The signed sponsorship is tied to one immutable contract call. A permit
// consumes the exact charge in the same transaction. No generic approval is
// available to a sponsored account.
func (w *Wallet) commit(ctx context.Context, j *journal, q Request, s base.Summary, call base.Call, target uint32) error {
	if w.cfg.Sponsor == "" {
		if q.Purpose != "" {
			return ErrPairing
		}
		return w.send(ctx, j, call, target)
	}
	if !w.paired() {
		return ErrPairing
	}
	session := &w.session
	if q.Purpose != "" {
		p, ok := w.chain.(proposer)
		if !ok || s.ObservedAt == 0 || s.ObservedAt > 1<<62 {
			return ErrState
		}
		proposed, err := p.Proposal(ctx, call, s.ObservedAt+600)
		if err != nil {
			return err
		}
		c := w.cfg
		expires := time.Now().Add(3 * time.Minute)
		text := fmt.Sprintf("Bunker-local-pay-v1:31337:%s:%s:%s:%s:%s:%s:%s:%s:%s:%s:%s:%s:%d:%d:%d:%d:%d",
			c.Payer, c.Genesis, c.Token, c.Escrow, c.Sponsor, call.Action, call.ID, call.Release, c.Providers[0], c.Providers[1], c.Providers[2], c.HourlyPerSlot, call.Hours, proposed.Nonce, proposed.PermitNonce, proposed.Deadline, expires.Unix())
		*session = pairing{pairedUntil: session.pairedUntil, expires: expires, text: text, call: call, target: target, proposal: proposed}
		return nil
	}
	call.Authorization = session.call.Authorization
	if session.call != call || session.target != target || !time.Now().Before(session.expires) || call.Authorization.Signature == "" {
		return ErrPairing
	}
	if err := base.VerifyProposal(w.cfg, call); err != nil {
		return ErrPairing
	}
	if j.Pending != nil {
		// Recover already established that this nonce is still unconsumed.
		// Refresh only the signatures for the same semantic operation.
		old := j.Pending.Call
		old.Authorization = call.Authorization
		if old != call || j.Pending.Target != target {
			return base.ErrPending
		}
		j.Pending.Call = call
		if err := w.save(j); err != nil {
			return err
		}
	}
	if err := w.send(ctx, j, call, target); err != nil {
		return err
	}
	*session = pairing{pairedUntil: session.pairedUntil}
	return nil
}
