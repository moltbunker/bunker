//go:build darwin || linux

package mailbox

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
)

const logicalID = "private-fixture-911"
const start int64 = 1800000000

type fixture struct {
	auth                  testkit.TransitionAuthority
	c                     Channel
	signing, ownerSigning ed25519.PrivateKey
	receipt, inbox        *ecdh.PrivateKey
	journal               [32]byte
}

func need(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newFixture(t testing.TB, seed [32]byte) fixture {
	t.Helper()
	derive := func(label string) [32]byte { return sha256.Sum256(append(seed[:], label...)) }
	signing := func(label string) ed25519.PrivateKey { k := derive(label); return ed25519.NewKeyFromSeed(k[:]) }
	box := func(label string) *ecdh.PrivateKey {
		k := derive(label)
		b, err := ecdh.X25519().NewPrivateKey(k[:])
		need(t, err)
		return b
	}
	key := func(label string) policy.Key { return policy.Key(signing(label).Public().(ed25519.PublicKey)) }
	f := fixture{signing: signing("sender"), ownerSigning: signing("owner"), receipt: box("reply"), inbox: box("inbox"), journal: derive("journal")}
	p := storage.InboxProgram{Agent: derive("agent"), RecipientBox: [32]byte(f.inbox.PublicKey().Bytes())}
	f.auth = testkit.NewTransition(t, seed, p.Scope)
	f.c = Channel{Slot: Slot{Network: "lab", Token: derive("token"), Starts: start - 1, Ends: start + 120, Uploader: key("e"), Collector: key("a"), Providers: [2]policy.Key{key("b"), key("c")}},
		Agent: p.Agent, Sender: f.auth.Sender, Owner: key("owner"), Recipient: key("recipient"), RecipientBox: p.RecipientBox, ReturnBox: [32]byte(f.receipt.PublicKey().Bytes())}
	return f
}

func (f fixture) sender(t testing.TB, db *storage.Store) *Sender {
	t.Helper()
	s, err := NewSender(f.c, db, f.signing, f.receipt, f.auth.Clock)
	need(t, err)
	return s
}

func (f fixture) owner(t testing.TB, db *storage.Store) *Owner {
	t.Helper()
	o, err := NewOwner(f.c, db, f.ownerSigning, f.inbox, f.auth.Clock, f.auth.Evaluator, f.auth.Limits, f.journal)
	need(t, err)
	return o
}

func openStore(t testing.TB, path string, existing bool) *storage.Store {
	t.Helper()
	lock, open := profile.Open, storage.Open
	if existing {
		lock, open = profile.OpenExisting, storage.OpenExisting
	}
	p, err := lock(path)
	need(t, err)
	t.Cleanup(func() { need(t, p.Close()) })
	s, err := open(t.Context(), p.Dir())
	need(t, err)
	t.Cleanup(func() { need(t, s.Close()) })
	return s
}

func queued(t testing.TB, s *Sender) saved {
	t.Helper()
	raw, err := s.local.db.ReadMailbox(t.Context(), storage.MailboxOutbound, s.local.channel.Slot.Token)
	need(t, err)
	item, err := s.local.readSaved(raw, false)
	need(t, err)
	return item
}

func TestMailboxProofBinding(t *testing.T) {
	ctx := t.Context()
	var seed [32]byte
	rand.Read(seed[:])
	f := newFixture(t, seed)
	root := t.TempDir()
	sender := f.sender(t, openStore(t, filepath.Join(root, "sender"), false))
	owner := f.owner(t, openStore(t, filepath.Join(root, "owner"), false))
	badReturn := f.c
	badReturn.ReturnBox = [32]byte{1}
	if _, err := NewOwner(badReturn, owner.local.db, f.ownerSigning, f.inbox, f.auth.Clock, f.auth.Evaluator, f.auth.Limits, f.journal); !errors.Is(err, ErrDenied) {
		t.Fatal("invalid return box", err)
	}
	payload := []byte("private test letter unknown to relay")
	need(t, sender.Queue(ctx, logicalID, start+30, payload))
	q := queued(t, sender)
	need(t, sender.Queue(ctx, logicalID, start+30, payload))
	if !bytes.Equal(q.Wire, queued(t, sender).Wire) {
		t.Fatal("retried a different envelope")
	}
	if err := sender.Queue(ctx, logicalID, start+30, []byte("changed")); !errors.Is(err, storage.ErrMailboxConflict) {
		t.Fatal("slot replaced", err)
	}
	if _, err := owner.Process(ctx, q.Wire, nil); err == nil {
		t.Fatal("missing authorization")
	}
	corrupt := bytes.Clone(q.Wire)
	corrupt[len(corrupt)-1] ^= 1
	if _, err := owner.Process(ctx, corrupt, f.auth.Grants); !errors.Is(err, ErrEnvelope) {
		t.Fatal("damaged body", err)
	}
	denied, stop := context.WithCancel(ctx)
	stop()
	if _, err := owner.Process(denied, q.Wire, f.auth.Grants); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}

	// Even a genuine owner signature on another tuple must leave the
	// encrypted sender copy intact. All fields are inside HPKE.
	for _, mutate := range []func(*confirmation){
		func(c *confirmation) { c.Revision = 0 }, func(c *confirmation) { c.Domain = requestDomain },
		func(c *confirmation) { c.Message.ID = "elsewhere" }, func(c *confirmation) { c.Message.Digest[0] ^= 1 },
		func(c *confirmation) { c.Message.Expires++ }, func(c *confirmation) { c.Message.Version++ },
		func(c *confirmation) { c.Message.Channel.Sender[0] ^= 1 }, func(c *confirmation) { c.Message.Channel.Agent[0] ^= 1 },
		func(c *confirmation) { c.Message.Channel.Recipient[0] ^= 1 }, func(c *confirmation) { c.Message.Channel.Slot.Token[0] ^= 1 },
	} {
		c := confirmation{confirmDomain, 1, q.Message, 1}
		mutate(&c)
		data, err := owner.local.seal(confirmDomain, f.c.ReturnBox, c)
		need(t, err)
		if _, err := sender.Confirm(ctx, data); !errors.Is(err, ErrEnvelope) {
			t.Fatal("accepted a different confirmation", err)
		}
	}
	forged, err := sender.local.seal(confirmDomain, f.c.ReturnBox, confirmation{confirmDomain, 1, q.Message, 1})
	need(t, err)
	if _, err = sender.Confirm(ctx, forged); !errors.Is(err, ErrEnvelope) {
		t.Fatal("forged owner confirmation", err)
	}
	if !bytes.Equal(q.Wire, queued(t, sender).Wire) {
		t.Fatal("sender lost copy")
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if revision, err := owner.Process(ctx, q.Wire, f.auth.Grants); err != nil || revision != 1 {
				t.Errorf("duplicate processing revision=%d err=%v", revision, err)
			}
		})
	}
	wg.Wait()
	for _, change := range []string{"payload", "expiry", "id"} {
		req := submission{q.Message, payload}
		switch change {
		case "payload":
			req.Body = []byte("changed")
			req.Message.Digest = sha256.Sum256(req.Body)
		case "expiry":
			req.Message.Expires++
		case "id":
			req.Message.ID = "other"
		}
		data, err := sender.local.seal(requestDomain, f.c.RecipientBox, req)
		need(t, err)
		_, err = owner.Process(ctx, data, f.auth.Grants)
		if change == "id" && !errors.Is(err, storage.ErrMailboxConflict) || change != "id" && !errors.Is(err, storage.ErrEventConflict) {
			t.Fatal(change, err)
		}
	}
	f.auth.Clock.Advance(30 * time.Second)
	if _, err := owner.Process(ctx, q.Wire, f.auth.Grants); !errors.Is(err, ErrInactive) {
		t.Fatal("expiry accepted", err)
	}
	if !bytes.Equal(q.Wire, queued(t, sender).Wire) {
		t.Fatal("expired copy lost")
	}
}

type crashSigner struct{ ed25519.PrivateKey }

func (crashSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	os.Exit(77)
	return nil, ErrDenied
}

func TestMailboxCommitCrash(t *testing.T) {
	if os.Getenv("BUNKER_MAILBOX_CRASH") == "1" {
		dir, err := os.Getwd()
		if err != nil || filepath.Base(dir) != "owner-crash" {
			t.Fatal("bad child dir")
		}
		var seed [32]byte
		_, err = io.ReadFull(os.Stdin, seed[:])
		need(t, err)
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 32769))
		need(t, err)
		f := newFixture(t, seed)
		o := f.owner(t, openStore(t, filepath.Join(dir, "profile"), false))
		o.local.signer = crashSigner{f.ownerSigning}
		_, err = o.Process(t.Context(), raw, f.auth.Grants)
		t.Fatal("failed to reach receipt signature", err)
	}
	var seed [32]byte
	rand.Read(seed[:])
	f := newFixture(t, seed)
	root := t.TempDir()
	dir := filepath.Join(root, "owner-crash")
	need(t, os.Mkdir(dir, 0700))
	sender := f.sender(t, openStore(t, filepath.Join(root, "sender"), false))
	need(t, sender.Queue(t.Context(), logicalID, start+30, []byte("recover receipt")))
	q := queued(t, sender)
	bin, err := os.Executable()
	need(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-test.run=^TestMailboxCommitCrash$")
	cmd.Env = []string{"BUNKER_MAILBOX_CRASH=1"}
	cmd.Dir = dir
	cmd.Stdin = io.MultiReader(bytes.NewReader(seed[:]), bytes.NewReader(q.Wire))
	var exit *exec.ExitError
	if err = cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() != 77 {
		t.Fatal("child did not exit after commit", err)
	}
	db := openStore(t, filepath.Join(dir, "profile"), true)
	if !db.Recovered() {
		t.Fatal("expected journal recovery")
	}
	o := f.owner(t, db)
	// A different input would succeed on an empty journal. It must hit the
	// pre-crash commit before retrying the original message.
	changed := q.Message
	changed.Expires++
	wire, err := sender.local.seal(requestDomain, f.c.RecipientBox, submission{changed, []byte("recover receipt")})
	need(t, err)
	if _, err = o.Process(ctx, wire, f.auth.Grants); !errors.Is(err, storage.ErrEventConflict) {
		t.Fatal("lost prior revision", err)
	}
	if revision, err := o.Process(ctx, q.Wire, f.auth.Grants); err != nil || revision != 1 {
		t.Fatal("recover", revision, err)
	}
	raw, err := db.ReadMailbox(ctx, storage.MailboxConfirmation, f.c.Slot.Token)
	need(t, err)
	receipt, err := o.local.readSaved(raw, true)
	need(t, err)
	if got, err := sender.Confirm(ctx, receipt.Wire); err != nil || got.Revision != 1 {
		t.Fatal("confirmation", err)
	}
}
