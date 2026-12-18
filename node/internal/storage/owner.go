package storage

import (
	"bytes"
	"context"
	"errors"
	"math"
	"slices"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/storage/statedb"
	"golang.org/x/crypto/chacha20poly1305"
)

func (s *Store) NewWriter(e *policy.Evaluator, p OwnerProgram, limits policy.Limits, key [32]byte, run OwnerHandler) (*Writer, error) {
	defer clear(key[:])
	if s == nil || e == nil || run == nil || key == ([32]byte{}) || p.Agent == (policy.Digest{}) || p.Release == (policy.Digest{}) || p.Schema == (policy.Digest{}) ||
		p.StateBytes == 0 || p.StateBytes > 1<<20 || p.MaxCommands > 64 || (p.SendBinding != "") != (p.MaxCommands > 0) ||
		(p.SendBinding != "" && (!intentToken.MatchString(p.SendBinding) || len(p.SendBinding) > 63)) ||
		limits.InputBytes > 262144 || limits.ReplyBytes > 1<<20 || limits.WallMS == 0 || limits.Fuel == 0 || limits.WasmMemoryBytes == 0 || limits.AmountMicrounits != 0 {
		return nil, ErrDecision
	}
	box, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, ErrState
	}
	anchor := e.Anchor()
	if anchor.Generation == 0 || anchor.Generation > math.MaxInt64 {
		return nil, policy.ErrStale
	}
	scope := p.Scope(anchor.Network, anchor.Owner, anchor.Audience)
	return &Writer{store: s, evaluator: e, program: p, scope: scope, history: s.historyFor(scope.Destination), box: box, anchor: anchor, run: run, limits: limits}, nil
}

type eventKey struct {
	inbox, payload policy.Digest
	auth           policy.Request
	grants         []policy.SignedGrant
	history        *recoveredHistory
}

func (w *Writer) authorize(ctx context.Context, k eventKey) error {
	if current := w.history.Load(); current != k.history || current.paused() || (current != nil && current.anchor != w.anchor) {
		return ErrWriterStale
	}
	if w.anchor != w.evaluator.Anchor() {
		return policy.ErrStale
	}
	return w.evaluator.Check(ctx, k.auth, k.grants)
}

// Apply runs guest code outside SQLite and outside the authority lock. Only
// a revision conflict permits a fresh invocation. Recovery after an ambiguous
// commit always begins with the same authenticated inbox lookup.
func (w *Writer) Apply(ctx context.Context, msg OwnerMessage) (Receipt, error) {
	if w.scope.Class != policy.Public {
		return Receipt{}, ErrDecision
	}
	return w.apply(ctx, msg, 0)
}

func (w *Writer) apply(ctx context.Context, msg OwnerMessage, inboxExpires int64) (Receipt, error) {
	if !intentToken.MatchString(msg.ID) || len(msg.Payload) > int(w.limits.InputBytes) || len(msg.Grants) == 0 || len(msg.Grants) > policy.MaxDelegations+1 {
		return Receipt{}, policy.ErrDenied
	}
	msg.Payload = bytes.Clone(msg.Payload)
	msg.Grants = slices.Clone(msg.Grants)
	for i, g := range msg.Grants {
		if len(g.Signature) > 4096 {
			return Receipt{}, policy.ErrDenied
		}
		msg.Grants[i].Signature = bytes.Clone(g.Signature)
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	k := eventKey{
		history: w.history.Load(),
		inbox:   ownerDigest("inbox", w.scope.Destination[:], msg.Sender[:], []byte(msg.ID)),
		payload: ownerDigest("payload", msg.Payload),
		auth:    policy.Request{Network: w.anchor.Network, Audience: w.anchor.Audience, Principal: msg.Sender, Generation: w.anchor.Generation, Phase: policy.Invocation, Scope: w.scope, Usage: w.limits, InboxExpires: inboxExpires},
		grants:  msg.Grants,
	}
	for range 4 {
		if err := w.authorize(ctx, k); err != nil {
			return Receipt{}, err
		}
		if old, ok, err := w.lookup(ctx, w.store.db, k); err != nil || ok {
			return old, err
		}
		rev, state, err := w.snapshot(ctx, w.store.db)
		if err != nil {
			return Receipt{}, err
		}
		if err := w.authorize(ctx, k); err != nil {
			return Receipt{}, err
		}
		invoke, stop := context.WithTimeout(ctx, time.Duration(w.limits.WallMS)*time.Millisecond)
		change, err := w.run(invoke, OwnerInvocation{Program: w.program, Limits: w.limits, Revision: uint64(rev), Snapshot: bytes.Clone(state), Payload: bytes.Clone(msg.Payload), ID: msg.ID, Sender: msg.Sender})
		timeout := invoke.Err()
		stop()
		if timeout != nil {
			return Receipt{}, timeout
		}
		// Another delivery can commit between the inbox miss and the
		// snapshot. Reconcile only an occupied private slot, using the
		// exact same sender, logical ID and authenticated payload.
		if w.scope.Class == policy.OwnerPrivate && (errors.Is(err, ErrMailboxConflict) || errors.Is(err, ErrMailboxFull)) {
			if old, ok, lookupErr := w.lookup(ctx, w.store.db, k); lookupErr != nil || ok {
				return old, lookupErr
			}
		}
		if err != nil {
			return Receipt{}, err
		}
		if err := ctx.Err(); err != nil {
			return Receipt{}, err
		}
		if err := w.validate(change); err != nil {
			return Receipt{}, err
		}
		if change.NextState != nil {
			state = change.NextState
		}
		result, err := w.commit(ctx, k, rev, msg.Payload, state, change)
		if errors.Is(err, errRetryOwner) {
			continue
		}
		return result, err
	}
	return Receipt{}, ErrContended
}

func (w *Writer) validate(c OwnerChange) error {
	if len(c.NextState) > int(w.program.StateBytes) || len(c.Reply) > int(w.limits.ReplyBytes) || len(c.Sends) > int(w.program.MaxCommands) {
		return ErrDecision
	}
	left := 1 << 20
	for _, effect := range c.Sends {
		if effect.Binding != w.program.SendBinding || len(effect.Payload) > left {
			return ErrDecision
		}
		left -= len(effect.Payload)
	}
	return nil
}

var errRetryOwner = errors.New("revision changed")

func (w *Writer) commit(ctx context.Context, k eventKey, rev int64, input, state []byte, c OwnerChange) (Receipt, error) {
	tx, err := w.store.db.BeginTx(ctx, nil)
	if err != nil {
		return Receipt{}, err
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	if err := w.authorize(ctx, k); err != nil {
		return Receipt{}, err
	}
	if previous, ok, err := w.lookup(ctx, tx, k); err != nil || ok {
		return previous, err
	}
	pos, _, err := w.snapshot(ctx, tx)
	if err != nil {
		return Receipt{}, err
	}
	if pos != rev {
		return Receipt{}, errRetryOwner
	}
	row := statedb.OwnerEvent{
		Stream: w.scope.Destination[:], Revision: rev + 1, InboxID: k.inbox[:], PayloadDigest: k.payload[:], Program: w.scope.Resource[:],
		Authority: w.anchor.Head[:], Generation: int64(w.anchor.Generation), EffectCount: int64(len(c.Sends)),
	}
	body := []byte{0}
	if c.Reply != nil {
		body = append([]byte{1}, c.Reply...)
	}
	row.StateBox = w.seal(row, "state", 0, state)
	row.InputBox = w.seal(row, "input", 0, input)
	row.ReplyBox = w.seal(row, "reply", 0, body)
	if err := q.SaveOwnerEvent(ctx, statedb.SaveOwnerEventParams(row)); err != nil {
		return Receipt{}, err
	}
	result := Receipt{Revision: uint64(row.Revision), Reply: bytes.Clone(c.Reply)}
	commands := make([]statedb.OwnerOutbox, 0, len(c.Sends))
	for i, send := range c.Sends {
		id := operationID(row, i)
		box := w.seal(row, "send", i, send.Payload)
		if err := q.QueueOwnerCommand(ctx, statedb.QueueOwnerCommandParams{
			Stream: row.Stream, Revision: row.Revision, Ordinal: int64(i), OperationID: id[:],
			CommandBox: box,
		}); err != nil {
			return Receipt{}, err
		}
		result.Commands = append(result.Commands, id)
		commands = append(commands, statedb.OwnerOutbox{Ordinal: int64(i), OperationID: id[:], CommandBox: box})
	}
	result.Event = committedEvent(row, commands)
	if err := w.evaluator.CommitTransition(ctx, k.auth, k.grants, tx); err != nil {
		return Receipt{}, err
	}
	return result, nil
}
