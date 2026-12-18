package dispatch

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
)

func testStore(t *testing.T, dir string) *storage.Store {
	t.Helper()
	if dir == "" {
		dir = t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	s, err := storage.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

type service struct {
	mu                sync.Mutex
	key               ed25519.PrivateKey
	rule              Rule
	clock             *testkit.Clock
	digest            [32]byte
	proof             []byte
	applied, requests int
	lose, refuse      bool
}

func (s *service) Deliver(ctx context.Context, raw []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	now := s.clock.Now().UnixMilli()
	v, err := s.rule.Authorize(raw, now)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(raw)
	if s.refuse {
		return nil, ErrUncertain
	}
	if s.applied > 0 && s.rule.Deduplicates {
		if hash != s.digest {
			return nil, ErrDenied
		}
		return bytes.Clone(s.proof), nil
	}
	payload, err := v.ReceiptPayload(raw, now)
	if err != nil {
		return nil, err
	}
	proof, err := records.Seal(s.key, payload)
	if err != nil {
		return nil, err
	}
	s.applied++
	s.digest = hash
	s.proof = proof
	if s.lose {
		s.lose = false
		return nil, ErrUncertain
	}
	return bytes.Clone(proof), nil
}

type scenario struct {
	authority ed25519.PrivateKey
	writer    *storage.Writer
	owner     Dispatcher
	svc       *service
	raw       []byte
	id        policy.Digest
	rule      Rule
}

func sign(t *testing.T, owner ed25519.PrivateKey, v Voucher) []byte {
	t.Helper()
	body, err := records.Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := records.Seal(owner, body)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func newScenario(t *testing.T, dedup bool) scenario {
	t.Helper()
	var seed, key [32]byte
	rand.Read(seed[:])
	rand.Read(key[:])
	base := sha256.Sum256(append(seed[:], "owner"...))
	root := ed25519.NewKeyFromSeed(base[:])
	t.Cleanup(func() { clear(root) })
	p := storage.OwnerProgram{Agent: sha256.Sum256([]byte("agent")), Release: sha256.Sum256([]byte("synthetic")), Schema: sha256.Sum256([]byte("v1")), StateBytes: 1024, MaxCommands: 1, SendBinding: Binding}
	auth := testkit.NewTransition(t, seed, p.Scope)
	db := testStore(t, "")
	writer, err := db.NewWriter(auth.Evaluator, p, auth.Limits, key, func(ctx context.Context, in storage.OwnerInvocation) (storage.OwnerChange, error) {
		return storage.OwnerChange{Sends: []storage.OwnerSend{{Binding: Binding, Payload: in.Payload}}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	provider, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recipient, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(secret) })
	ext := Extension{Provider: policy.Key(provider), LeaseID: "lease-storage", Seconds: 300, Recipient: policy.Key(recipient)}
	body, err := records.Canonical(ext)
	if err != nil {
		t.Fatal(err)
	}
	result, err := writer.Apply(t.Context(), storage.OwnerMessage{Sender: auth.Sender, ID: "storage-1", Payload: body, Grants: auth.Grants})
	if err != nil || len(result.Commands) != 1 {
		t.Fatal("commit proposal", err)
	}
	id := result.Commands[0]
	now := auth.Clock.Now().UnixMilli()
	r := Rule{Anchor: auth.Evaluator.Anchor(), Operation: id, Request: ext, StartsMS: now, EndsMS: now + 60000, Deduplicates: dedup}
	svc := &service{clock: auth.Clock, key: secret, rule: r}
	d := dispatcher(db, svc, auth.Clock, r)
	raw := sign(t, root, r.template())
	if err := d.StageOwner(t.Context(), writer, id, raw); err != nil {
		t.Fatal("stage", err)
	}
	return scenario{root, writer, d, svc, raw, id, r}
}

func dispatcher(db *storage.Store, to Destination, clock *testkit.Clock, rule Rule) Dispatcher {
	return Dispatcher{State: db, Now: clock.Now, Recipient: to, Current: func(context.Context, policy.Digest) (Rule, error) { return rule, nil }}
}

func TestTwoCouriers(t *testing.T) {
	f := newScenario(t, true)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	proof := make(chan []byte, 2)
	for range 2 {
		courier := dispatcher(testStore(t, ""), f.svc, f.svc.clock, f.rule)
		if err := courier.StageForward(ctx, f.id, f.raw); err != nil {
			t.Fatal(err)
		}
		wg.Go(func() {
			if _, err := courier.Send(ctx, f.id); err != nil {
				t.Error(err)
				return
			}
			row, err := courier.State.Delivery(ctx, f.id)
			if err != nil {
				t.Error(err)
				return
			}
			proof <- row.Evidence
		})
	}
	wg.Wait()
	close(proof)
	if f.svc.applied != 1 || f.svc.requests != 2 || len(proof) != 2 {
		t.Fatal("expected one effect and two confirmations")
	}
	for b := range proof {
		if _, err := f.owner.Confirm(ctx, f.id, b); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.owner.Send(ctx, f.id); err != nil || f.svc.requests != 2 {
		t.Fatal("retried confirmed action", err)
	}
	if _, _, err := f.writer.Command(ctx, f.rule.Anchor, f.id); !errors.Is(err, storage.ErrDelivery) {
		t.Fatal("command still pending")
	}
}

func TestBoundedRecovery(t *testing.T) {
	for _, tc := range []struct {
		name                string
		dedup, lose, refuse bool
		requests, applied   int
		want                error
	}{
		{"lost", true, true, false, 2, 1, nil},
		{"ambiguous", false, true, false, 1, 1, ErrReconcile},
		{"offline", true, false, true, 3, 0, ErrReconcile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newScenario(t, tc.dedup)
			f.svc.lose, f.svc.refuse = tc.lose, tc.refuse
			if !tc.dedup && f.owner.StageForward(t.Context(), f.id, f.raw) == nil {
				t.Fatal("non-idempotent forwarding")
			}
			for range 2 {
				_, err := f.owner.Send(t.Context(), f.id)
				if !errors.Is(err, tc.want) {
					t.Fatal("unexpected state", err)
				}
			}
			if f.svc.requests != tc.requests || f.svc.applied != tc.applied {
				t.Fatal("excessive delivery", f.svc.requests, f.svc.applied)
			}
		})
	}
}

func TestVerifyEveryRecipientRequest(t *testing.T) {
	f := newScenario(t, true)
	ctx := t.Context()
	for _, change := range []func(*Voucher){
		func(v *Voucher) { v.Network = "another" },
		func(v *Voucher) { v.Generation++ },
		func(v *Voucher) { v.Writer[0] ^= 1 },
		func(v *Voucher) { v.Operation[0] ^= 1 },
		func(v *Voucher) { v.Request.Seconds++ },
		func(v *Voucher) { v.Request.Provider[0] ^= 1 },
		func(v *Voucher) { v.Request.Recipient[0] ^= 1 },
		func(v *Voucher) { v.Request.LeaseID = "another" },
		func(v *Voucher) { v.Request.MaxSpendMicrounits = 1 },
		func(v *Voucher) { v.Deduplicates = false },
		func(v *Voucher) { v.ExpiresMS++ },
	} {
		v := f.rule.template()
		change(&v)
		raw := sign(t, f.authority, v)
		if _, err := f.svc.Deliver(ctx, raw); err == nil {
			t.Fatal("recipient widened its rule")
		}
		if err := f.owner.StageForward(ctx, f.id, raw); err == nil {
			t.Fatal("forwarder widened its rule")
		}
	}
	if _, err := f.owner.Confirm(ctx, f.id, f.raw); err == nil {
		t.Fatal("voucher used as acknowledgement")
	}
	f.svc.clock.Advance(time.Minute)
	if _, err := f.svc.Deliver(ctx, f.raw); err == nil {
		t.Fatal("expired at recipient")
	}
	if _, err := f.owner.Send(ctx, f.id); err == nil {
		t.Fatal("expired at sender")
	}
	f.svc.clock.Advance(-2 * time.Minute)
	if _, err := f.owner.Send(ctx, f.id); err == nil {
		t.Fatal("clock rollback")
	}
	if f.svc.applied != 0 {
		t.Fatal("unauthorized action")
	}
}

// The child calls a real local HTTP service and exits in Deliver after
// acceptance and before returning the proof to the Go dispatcher.
type crashAfterReply struct{ address string }

func (c crashAfterReply) Deliver(ctx context.Context, raw []byte) ([]byte, error) {
	host, _, err := net.SplitHostPort(c.address)
	if err != nil || host != "127.0.0.1" {
		return nil, ErrDenied
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://"+c.address+"/", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	proof, err := io.ReadAll(io.LimitReader(res.Body, 1025))
	if err == nil && res.StatusCode == 200 && len(proof) > 0 && len(proof) <= 1024 {
		os.Exit(75)
	}
	return nil, ErrDenied
}

type publicInput struct {
	Address string
	Rule    Rule
}

func TestGoDispatcherCrash(t *testing.T) {
	if os.Getenv("BUNKER_FIXTURE_CRASH_DELIVERY") == "1" {
		var input publicInput
		if err := json.NewDecoder(io.LimitReader(os.Stdin, 8192)).Decode(&input); err != nil {
			t.Fatal(err)
		}
		dir, err := os.Getwd()
		if err != nil || filepath.Base(dir) != "dispatch-fixture" {
			t.Fatal("invalid fixture")
		}
		d := dispatcher(testStore(t, dir), crashAfterReply{input.Address}, testkit.NewClock(time.UnixMilli(input.Rule.StartsMS)), input.Rule)
		_, err = d.Send(t.Context(), input.Rule.Operation)
		t.Fatal("did not crash after acceptance", err)
	}
	f := newScenario(t, true)
	dir := filepath.Join(t.TempDir(), "dispatch-fixture")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	before := dispatcher(testStore(t, dir), f.svc, f.svc.clock, f.rule)
	if err := before.StageForward(t.Context(), f.id, f.raw); err != nil {
		t.Fatal(err)
	}
	if err := before.State.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("local socket unavailable")
	}
	server := httptest.Server{Listener: listener, Config: &http.Server{ReadTimeout: time.Second, WriteTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 2049))
		if err != nil {
			w.WriteHeader(400)
			return
		}
		proof, err := f.svc.Deliver(r.Context(), raw)
		if err != nil {
			w.WriteHeader(403)
			return
		}
		w.Write(proof)
	})}}
	server.Start()
	defer server.Close()
	data, err := json.Marshal(publicInput{listener.Addr().String(), f.rule})
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, exe, "-test.run=^TestGoDispatcherCrash$")
	child.Dir = dir
	child.Env = []string{"BUNKER_FIXTURE_CRASH_DELIVERY=1"}
	child.Stdin = bytes.NewReader(data)
	var exit *exec.ExitError
	if err := child.Run(); !errors.As(err, &exit) || exit.ExitCode() != 75 {
		t.Fatal("child did not exit after receipt", err)
	}
	server.Close()
	if f.svc.applied != 1 {
		t.Fatal("recipient did not accept action")
	}
	recovered := dispatcher(testStore(t, dir), f.svc, f.svc.clock, f.rule)
	row, err := recovered.State.Delivery(ctx, f.id)
	if err != nil || row.Phase != "uncertain" || row.Attempts != 1 || !bytes.Equal(row.Voucher, f.raw) || !recovered.State.Recovered() {
		t.Fatal("crash lost operation", err)
	}
	receipt, err := recovered.Send(ctx, f.id)
	if err != nil || receipt.Operation != f.id || f.svc.applied != 1 || f.svc.requests != 2 {
		t.Fatal("recovery repeated external action", err)
	}
}
