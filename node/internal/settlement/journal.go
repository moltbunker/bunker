// Package settlement coordinates an explicitly selected local EVM wallet.
// The profile lock gives the daemon exclusive ownership of the journal.
package settlement

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"bunker.local/node/internal/chain/base"
	"bunker.local/node/internal/privatefs"
)

const journalName = "local-evm.json"
const maxJournal = 8 << 20

var (
	ErrJournal = errors.New("invalid or unavailable local payment journal")
	ErrState   = errors.New("payment does not match the release or its state")
	ErrLimit   = errors.New("BUNKER payment exceeds the approved limit or balance")
)

type backend interface {
	Summary(context.Context, string) (base.Summary, error)
	Balance(context.Context, string) (string, error)
	Allowance(context.Context) (string, error)
	Nonce(context.Context) (uint64, error)
	Send(context.Context, base.Call, uint64) (base.Receipt, error)
	Recover(context.Context, base.Call, uint64) (base.Receipt, error)
	Verify(context.Context, base.Call, uint64, base.Receipt) error
}

// Only the most recent receipt per order is needed to anchor the preceding
// history to its canonical block. Keep approvals separate until consumed.
type entry struct {
	Call    base.Call
	Nonce   uint64
	Target  uint32
	Receipt base.Receipt
}
type journal struct {
	Config   base.Config
	Orders   map[string]entry
	Approval *entry
	Pending  *entry
	Head     *entry
}

type Wallet struct {
	session pairing
	chain   backend
	cfg     base.Config
	path    string
	slot    chan struct{}
}

// Sponsored is fixed by the verified manifest for this daemon boot. A
// desktop lifecycle grant must never spend through an unlocked direct payer.
func (w *Wallet) Sponsored() bool { return w.cfg.Sponsor != "" }

// HourlyPerSlot is the verified hourly price for one of three hosting slots.
func (w *Wallet) HourlyPerSlot() string { return w.cfg.HourlyPerSlot }

// Open never silently converts a paid profile to a free profile or switches
// it to a new genesis, token, escrow, payer, price or payout set.
func Open(ctx context.Context, profile, manifest string) (*Wallet, error) {
	path := filepath.Join(profile, journalName)
	_, err := os.Lstat(path)
	fresh := errors.Is(err, os.ErrNotExist)
	if fresh && manifest == "" {
		return nil, nil
	}
	if err != nil && !fresh || manifest == "" || !filepath.IsAbs(manifest) || !privatefs.RuntimeDir(profile) {
		return nil, ErrJournal
	}
	var cfg base.Config
	if readJSON(manifest, 4096, &cfg) != nil {
		return nil, ErrJournal
	}
	w := &Wallet{path: path, cfg: cfg, slot: make(chan struct{}, 1)}
	if !fresh {
		j, err := w.load()
		if err != nil || j == nil {
			return nil, ErrJournal
		}
	}
	w.chain, err = base.Open(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if fresh {
		if err = w.save(&journal{Config: cfg, Orders: map[string]entry{}}); err != nil {
			return nil, err
		}
	}
	return w, nil
}

func readJSON(path string, limit int64, dst any) error {
	f, err := privatefs.OpenFile(path)
	if err != nil {
		return ErrJournal
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > limit || !privatefs.Empty(f) {
		return ErrJournal
	}
	d := json.NewDecoder(io.LimitReader(f, limit+1))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return ErrJournal
	}
	return nil
}

func (w *Wallet) load() (*journal, error) {
	var j journal
	if readJSON(w.path, maxJournal, &j) != nil || j.Orders == nil || j.Config != w.cfg {
		return nil, ErrJournal
	}
	return &j, nil
}

// Re-read from disk at each operation. In particular, if syncing a rename
// fails, no in-memory state may justify allocating a second nonce.
func (w *Wallet) save(j *journal) error {
	raw, err := json.Marshal(j)
	if err != nil || len(raw) > maxJournal {
		return ErrJournal
	}
	root := filepath.Dir(w.path)
	dir, err := os.Open(root)
	if err != nil {
		return ErrJournal
	}
	defer dir.Close()
	f, err := os.CreateTemp(root, ".payment-")
	if err != nil {
		return ErrJournal
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if errors.Join(err, f.Sync(), f.Close()) != nil || os.Rename(f.Name(), w.path) != nil || dir.Sync() != nil {
		return ErrJournal
	}
	return nil
}

func (w *Wallet) send(ctx context.Context, j *journal, call base.Call, target uint32) error {
	if pending := j.Pending; pending != nil {
		if pending.Call != call || pending.Target != target {
			return base.ErrPending
		}
		// The intent survived a restart. The caller has just rechecked the
		// current reservation, release lifetime and approval. Reuse its nonce.
		return w.finish(ctx, j)
	}
	nonce, err := w.chain.Nonce(ctx)
	if err != nil {
		return err
	}
	j.Pending = &entry{Call: call, Nonce: nonce, Target: target}
	if err = w.save(j); err != nil {
		return err
	}
	return w.finish(ctx, j)
}

func (w *Wallet) finish(ctx context.Context, j *journal) error {
	p := j.Pending
	receipt, err := w.chain.Send(ctx, p.Call, p.Nonce)
	if err != nil {
		if errors.Is(err, base.ErrUnsent) {
			j.Pending = nil
			if saveErr := w.save(j); saveErr != nil {
				return saveErr
			}
		}
		return err
	}
	return w.record(j, receipt)
}

func (w *Wallet) record(j *journal, receipt base.Receipt) error {
	p := j.Pending
	p.Receipt = receipt
	j.Head = p
	switch p.Call.Action {
	case "approve":
		j.Approval = p
		if p.Call.Amount == "0" {
			j.Approval = nil
		}
	case "reserve", "extend":
		j.Approval = nil
		j.Orders[p.Call.ID] = *p
	default:
		j.Orders[p.Call.ID] = *p
	}
	j.Pending = nil
	return w.save(j)
}
