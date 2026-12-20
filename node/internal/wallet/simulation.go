// Package wallet runs an isolated, zero-value simulation. It has no signer,
// chain endpoint, token address or way to change a real deployment.
package wallet

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"

	"bunker.local/node/internal/chain/fixture"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

const (
	Network      = fixture.Network
	Asset        = fixture.Asset
	MaxHours     = 366 * 24
	MaxCredit    = 1 << 50
	maxOrders    = 256
	quoteSeconds = 300
)

var (
	ErrInvalid  = errors.New("invalid simulated order")
	ErrConflict = errors.New("order or operation already used with different terms")
	ErrMissing  = errors.New("simulated operation not found")
	ErrFunds    = errors.New("insufficient simulated balance")
	ErrPhase    = errors.New("simulated operation cannot advance from this state")
	ErrClock    = errors.New("wallet clock moved backwards")
	ErrJournal  = errors.New("wallet journal unavailable")
	ErrLimit    = errors.New("simulation order limit reached")
	validName   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)
)

type Journal interface {
	Append(ctx context.Context, revision uint64, data []byte) error
	Replay(ctx context.Context, apply func([]byte) error) error
}

// All amounts are exact synthetic units. One whole hour covers three slots.
// The fixture rate must split exactly at 95%/4%/1% and across all slots.
func ValidFunding(credit, hourly uint64) bool {
	return credit > 0 && credit <= MaxCredit && hourly > 0 && hourly <= MaxCredit/MaxHours && hourly%300 == 0
}

type Action string

const (
	Get       Action = "get"
	Quote     Action = "quote"
	Request   Action = "request"
	Cancel    Action = "cancel"
	Submit    Action = "submit"
	Settle    Action = "settle"
	Refund    Action = "refund"
	Reorg     Action = "reorg"
	Reconcile Action = "reconcile"
)

type Command struct {
	Action   Action
	ID       string
	Order    string
	Hours    uint32
	Digest   [32]byte
	Served   uint32
	Offer    string `json:",omitempty"` // canonical base64 keeps commands comparable
	MaxUnits uint64 `json:",omitempty"`
}

type event struct {
	At     uint64
	Caller string
	Command
	// Only the first event supplies the profile-bound account and funding.
	Profile, Account string
	Credit, Hourly   uint64
	Issuer           []byte           `json:",omitempty"`
	Receipt          *fixture.Receipt `json:",omitempty"`
	Payer            []byte           `json:",omitempty"`
	RequirePayer     bool             `json:",omitempty"`
	RequireIssuer    bool             `json:",omitempty"`
	Approval         *approval        `json:",omitempty"`
}

type operation struct {
	payment *v1.SimulatedPayment
	caller  string
	done    map[Action]Command
	parent  fixture.Checkpoint
}

type Simulation struct {
	mu                                  sync.Mutex
	head                                fixture.Checkpoint
	observers                           [2]fixture.Observer
	disputed                            string
	journal                             Journal
	now                                 func() time.Time
	profile                             string
	account                             string
	issuer                              []byte
	payer                               []byte
	generation                          uint64
	boot                                [32]byte
	initial, hourly, revision, lastTime uint64
	lastID                              string
	orders                              map[string]string
	operations                          map[string]*operation
	failed                              bool
}

// Open never invents funds during recovery. The journal is authoritative,
// including any submitted operation whose confirmation was interrupted.
func Open(ctx context.Context, journal Journal, profile string, credit, hourly uint64) (*Simulation, error) {
	return OpenWithIssuer(ctx, journal, profile, credit, hourly, nil)
}

// OpenWithIssuer pins a synthetic provider only when creating the journal.
// On restart the original pin is mandatory and comes from the first record.
func OpenWithIssuer(ctx context.Context, journal Journal, profile string, credit, hourly uint64, issuer []byte) (*Simulation, error) {
	return OpenWithPins(ctx, journal, profile, credit, hourly, issuer, nil, 0)
}

// OpenWithPins accepts public fixture pins only at creation. The generation
// comes from the current daemon boot, never from a client.
func OpenWithPins(ctx context.Context, journal Journal, profile string, credit, hourly uint64, issuer, payer []byte, generation uint64) (*Simulation, error) {
	s := &Simulation{
		now: time.Now, journal: journal, profile: profile, generation: generation,
		orders: make(map[string]string), operations: make(map[string]*operation),
		head: fixture.Genesis(), observers: [2]fixture.Observer{fixture.Local{}, fixture.Local{}},
	}
	err := journal.Replay(ctx, func(raw []byte) error {
		var e event
		if json.Unmarshal(raw, &e) != nil {
			return ErrJournal
		}
		canonical, err := json.Marshal(e)
		if err != nil || !bytes.Equal(canonical, raw) {
			return ErrJournal
		}
		return s.apply(ctx, e, true)
	})
	if err != nil {
		return nil, ErrJournal
	}
	if s.revision == 0 {
		if !ValidFunding(credit, hourly) {
			return nil, ErrInvalid
		}
		var id [16]byte
		rand.Read(id[:])
		e := event{At: uint64(s.now().Unix()), Profile: profile, Account: "sim-" + hex.EncodeToString(id[:]),
			Credit: credit, Hourly: hourly, Issuer: issuer, Payer: payer,
			RequirePayer: len(payer) != 0, RequireIssuer: len(issuer) != 0}
		if err := s.apply(ctx, e, false); err != nil {
			return nil, err
		}
	} else if credit != 0 || hourly != 0 || len(issuer) != 0 || len(payer) != 0 {
		return nil, ErrConflict
	}
	return s, nil
}

func (s *Simulation) commit(ctx context.Context, e event, replay bool) error {
	if !replay {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := json.Marshal(e)
		if err != nil || s.journal.Append(ctx, s.revision+1, data) != nil {
			// A cancellation can race a commit. Refuse all further reads
			// and writes until reopening and replaying the durable result.
			s.failed = true
			return ErrJournal
		}
	}
	s.revision++
	s.lastTime = e.At
	return nil
}

// Execute serializes concurrent callers. Ordinary retries return the current
// snapshot. A consumed payer signature is refused even on the same operation.
func (s *Simulation) Execute(ctx context.Context, caller string, cmd Command) (*v1.WalletSnapshot, error) {
	return s.ExecuteWithApproval(ctx, caller, cmd, nil)
}

// ExecuteWithApproval consumes a signature in memory, under the same lock
// as expiry, reservation checks and submission. It never enters Command.
func (s *Simulation) ExecuteWithApproval(ctx context.Context, caller string, cmd Command, signature []byte) (*v1.WalletSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return nil, ErrJournal
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := s.now().Unix()
	if now <= 0 || uint64(now) < s.lastTime {
		return nil, ErrClock
	}
	at := uint64(now)
	if s.needsExpiry(at) {
		if err := s.apply(ctx, event{At: at, Command: Command{Action: "expire"}}, false); err != nil {
			return nil, err
		}
	}
	e := event{At: at, Caller: caller, Command: cmd}
	if err := s.approve(&e, signature); err != nil {
		return nil, err
	}
	id := cmd.ID
	if cmd.Action == Get {
		if cmd != (Command{Action: Get, ID: id}) {
			return nil, ErrInvalid
		}
		if id == "" {
			id = s.lastID
		}
		if id != "" && s.operations[id] == nil {
			return nil, ErrMissing
		}
	} else if err := s.apply(ctx, e, false); err != nil {
		return nil, err
	}
	r := s.snapshot(at, id)
	if len(s.payer) != 0 && r.Payment.GetState() == "reserved" {
		raw, err := decision(r, s.generation, s.challenge(r.Payment))
		if err != nil {
			return nil, err
		}
		r.Payment.Decision = raw
	}
	return r, nil
}

func (s *Simulation) needsExpiry(at uint64) bool {
	for _, op := range s.operations {
		if expirable(op.payment, at) {
			return true
		}
	}
	return false
}

func expirable(p *v1.SimulatedPayment, at uint64) bool {
	return (p.State == "quoted" || p.State == "reserved") && p.QuoteExpiresUnix <= at
}

func (s *Simulation) apply(ctx context.Context, e event, replay bool) error {
	if !s.validApproval(e) {
		return ErrJournal
	}
	if e.Receipt != nil && (e.Action != Settle && e.Action != Reconcile || !replay) {
		return ErrJournal
	}
	if e.At == 0 || e.At < s.lastTime || e.At > 253402300799-quoteSeconds {
		return ErrClock
	}
	if s.revision == 0 {
		if err := s.restoreIssuer(e.Issuer); err != nil {
			return err
		}
		// A missing key on a pinned journal cannot select the original unsigned mode.
		if e.RequirePayer != (len(e.Payer) != 0) || e.RequireIssuer != (len(e.Issuer) != 0) {
			return ErrJournal
		}
		if err := s.restorePayer(e.Payer); err != nil {
			return err
		}
		id, err := hex.DecodeString(trimAccount(e.Account))
		if err != nil || len(id) != 16 || "sim-"+hex.EncodeToString(id) != e.Account || e.Profile != s.profile || e.Caller != "" || e.Command != (Command{}) || !ValidFunding(e.Credit, e.Hourly) {
			return ErrJournal
		}
		if err := s.commit(ctx, e, replay); err != nil {
			return err
		}
		s.initial, s.hourly, s.account = e.Credit, e.Hourly, e.Account
		return nil
	}
	if e.Profile != "" || e.Account != "" || e.Credit != 0 || e.Hourly != 0 || len(e.Issuer) != 0 || len(e.Payer) != 0 || e.RequirePayer || e.RequireIssuer ||
		e.Action != Quote && (e.Offer != "" || e.MaxUnits != 0) {
		return ErrInvalid
	}
	if e.Action == "expire" {
		if e.Caller != "" || e.Command != (Command{Action: "expire"}) || !s.needsExpiry(e.At) {
			return ErrJournal
		}
		if err := s.commit(ctx, e, replay); err != nil {
			return err
		}
		s.lastID = ""
		for id, op := range s.operations {
			if expirable(op.payment, e.At) {
				op.payment.State = "expired"
				delete(s.orders, op.payment.Order)
				if id > s.lastID {
					s.lastID = id
				}
			}
		}
		return nil
	}
	if e.Caller == "" || len(e.Caller) > 96 || !validName.MatchString(e.ID) || s.needsExpiry(e.At) {
		return ErrInvalid
	}
	op := s.operations[e.ID]
	if op != nil {
		if op.caller != e.Caller {
			return ErrConflict
		}
		if prev, ok := op.done[e.Action]; ok {
			if replay || prev != e.Command {
				return ErrConflict
			}
			return nil
		}
	}
	var next *v1.SimulatedPayment
	if e.Action == Quote {
		if !validName.MatchString(e.Order) || e.Hours == 0 || e.Hours > MaxHours || e.Served != 0 || e.Digest != ([32]byte{}) {
			return ErrInvalid
		}
		if op != nil || s.orders[e.Order] != "" {
			return ErrConflict
		}
		if len(s.operations) >= maxOrders {
			return ErrLimit
		}
		total := s.hourly * uint64(e.Hours)
		expiry := e.At + quoteSeconds
		// The profile, principal and order are part of the decision.
		nonce := s.revision + 1
		terms := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|three-slots|95/4/1|%s|%s|%s|%s|%s|%d|%d|%d|%d", Network, Asset, s.profile, s.account, e.Caller, e.ID, e.Order, e.Hours, total, expiry, nonce)))
		next = &v1.SimulatedPayment{OperationId: e.ID, Nonce: nonce, Order: e.Order, Hours: e.Hours, State: "quoted", TotalUnits: total, QuoteExpiresUnix: expiry, TermsSha256: terms[:]}
		if err := s.bindOffer(e, next); err != nil {
			return err
		}
		op = &operation{caller: e.Caller, done: make(map[Action]Command)}
	} else {
		if op == nil {
			return ErrMissing
		}
		if e.Order != "" || e.Hours != 0 || e.Action != Refund && e.Served != 0 || !bytes.Equal(op.payment.TermsSha256, e.Digest[:]) {
			return ErrInvalid
		}
		next = proto.Clone(op.payment).(*v1.SimulatedPayment)
		if err := s.transition(ctx, next, &e, replay); err != nil {
			return err
		}
	}
	if err := s.commit(ctx, e, replay); err != nil {
		return err
	}
	switch e.Action {
	case Settle, Reconcile:
		op.parent, s.head, s.disputed = s.head, e.Receipt.Block, ""
	case Reorg:
		s.head, s.disputed = op.parent, e.ID
	}
	op.payment = next
	op.done[e.Action] = e.Command
	s.operations[e.ID] = op
	if e.Action == Cancel {
		delete(s.orders, next.Order)
	} else {
		s.orders[next.Order] = e.ID
	}
	s.lastID = e.ID
	return nil
}

func trimAccount(account string) string {
	if len(account) != 36 || account[:4] != "sim-" {
		return ""
	}
	return account[4:]
}

func (s *Simulation) transition(ctx context.Context, p *v1.SimulatedPayment, e *event, replay bool) error {
	// Keep every disputed unit locked until the same transaction appears on
	// the replacement branch. Earlier confirmed orders can still close.
	if s.disputed != "" && (e.Action == Request || e.Action == Submit || e.Action == Settle) {
		return ErrPhase
	}
	switch {
	case e.Action == Request && p.State == "quoted":
		if s.snapshot(e.At, "").AvailableUnits < p.TotalUnits {
			return ErrFunds
		}
		p.State = "reserved"
	case e.Action == Cancel && (p.State == "quoted" || p.State == "reserved"):
		p.State = "cancelled"
	case e.Action == Submit && p.State == "reserved":
		// This durable identity represents exactly one synthetic transfer.
		// After submission no cancellation can release the reservation.
		p.State = "pending"
		p.Transaction = "sim-tx-" + hex.EncodeToString(p.TermsSha256)
	case e.Action == Reorg && p.State == "confirmed" && s.disputed == "" && s.head.Hash == p.BlockHash && p.OrphanedBlockHash == "":
		p.OrphanedBlockHash, p.BlockHash, p.BlockNumber = p.BlockHash, "", 0
		p.State = "disputed"
	case e.Action == Settle && p.State == "pending",
		e.Action == Reconcile && p.State == "disputed" && s.disputed == e.ID:
		deposit := fixture.Deposit{Account: s.account, Operation: e.ID, Transaction: p.Transaction, Nonce: p.Nonce, Units: p.TotalUnits}
		if replay {
			if e.Receipt == nil || !fixture.Verify(deposit, s.head, p.OrphanedBlockHash, *e.Receipt) {
				return ErrJournal
			}
		} else {
			receipt, err := fixture.Read(ctx, s.observers, deposit, s.head, p.OrphanedBlockHash)
			if err != nil {
				return err
			}
			e.Receipt = &receipt
		}
		p.BlockHash, p.BlockNumber = e.Receipt.Block.Hash, e.Receipt.Block.Number
		p.State = "confirmed"
	case e.Action == Refund && p.State == "confirmed" && e.Served <= p.Hours:
		used := uint64(e.Served) * s.hourly
		p.ServedHours = e.Served
		p.ProviderUnits = used / 100 * 95
		p.BurnedUnits = used / 100 * 4
		p.TreasuryUnits = used / 100
		p.RefundedUnits = p.TotalUnits - used
		p.State = "closed"
	default:
		return ErrPhase
	}
	return nil
}

func (s *Simulation) snapshot(at uint64, id string) *v1.WalletSnapshot {
	r := &v1.WalletSnapshot{Profile: s.profile, Revision: s.revision, ObservedUnix: at, Network: Network, Account: s.account, Asset: Asset,
		HourlyUnits: s.hourly, InitialUnits: s.initial, DisputedOperationId: s.disputed, HeadHash: s.head.Hash, HeadNumber: s.head.Number, OfferIssuer: bytes.Clone(s.issuer), Payer: bytes.Clone(s.payer), Generation: s.generation}
	for _, op := range s.operations {
		p := op.payment
		switch p.State {
		case "reserved":
			r.ReservedUnits += p.TotalUnits
		case "pending":
			r.PendingUnits += p.TotalUnits
		case "disputed":
			r.DisputedUnits += p.TotalUnits
		case "confirmed":
			r.EscrowUnits += p.TotalUnits
		case "closed":
			r.ProviderUnits += p.ProviderUnits
			r.BurnedUnits += p.BurnedUnits
			r.TreasuryUnits += p.TreasuryUnits
			r.RefundedUnits += p.RefundedUnits
		}
	}
	r.AvailableUnits = s.initial - r.ReservedUnits - r.PendingUnits - r.DisputedUnits - r.EscrowUnits - r.ProviderUnits - r.BurnedUnits - r.TreasuryUnits
	if op := s.operations[id]; op != nil {
		r.Payment = proto.Clone(op.payment).(*v1.SimulatedPayment)
	}
	return r
}
