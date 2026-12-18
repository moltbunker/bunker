//go:build darwin && cgo

package workflow

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/identity/workload"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
)

const privateMarker = "synthetic-owner-note-a731"

type fixture struct {
	dir     string
	enroll  Enrollment
	agent   *workload.Agent
	owner   ed25519.PrivateKey
	receipt map[string]ed25519.PrivateKey
	cert    map[string]tls.Certificate
	pin     [32]byte
	expiry  int64
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func key(t *testing.T) (policy.Key, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	return policy.Key(pub), priv
}
func seal(t *testing.T, k ed25519.PrivateKey, body []byte) []byte {
	t.Helper()
	out, err := records.Seal(k, body)
	check(t, err)
	return out
}
func canonical(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := records.Canonical(v)
	check(t, err)
	return raw
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := t.Context()
	dir, err := os.MkdirTemp("/private/tmp", "bunker-wf-")
	check(t, err)
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	p, err := profile.Open(dir)
	check(t, err)
	defer p.Close()
	db, err := storage.Open(ctx, dir)
	check(t, err)
	defer db.Close()
	node, err := peer.LoadOrCreate(dir)
	check(t, err)
	defer node.Close()
	check(t, db.BindPeer(ctx, node.Public()))
	check(t, db.Shutdown(ctx))
	f := &fixture{dir: dir, receipt: map[string]ed25519.PrivateKey{}, cert: map[string]tls.Certificate{}}
	e := &f.enroll
	e.Domain, e.Version, e.Network, e.Generation = "bunker/workflow-enrollment", 1, "workflow-test", 1
	e.Audience = policy.Key(node.Public())
	e.Owner, f.owner = key(t)
	f.agent, err = workload.NewAgent(e.Network, workload.AgentID{17})
	check(t, err)
	t.Cleanup(func() { f.agent.Close() })
	e.Subject = policy.Key(f.agent.Public())
	var journal [32]byte
	rand.Read(journal[:])
	e.KeyHash = sha256.Sum256(journal[:])
	check(t, os.WriteFile(filepath.Join(dir, "workflow.key"), journal[:], 0600))
	clear(journal[:])
	now := time.Now()
	f.expiry = now.Add(8 * time.Minute).Unix()
	head := policy.Head{Network: e.Network, Audience: e.Audience, Generation: 1, NotBefore: now.Unix() - 10, Expires: f.expiry}
	for i, name := range []string{Model, Email, Repository} {
		b := Binding{Name: name, Target: []string{"summarize", "editor", "reviewed-tree"}[i]}
		b.Recipient, f.receipt[name] = key(t)
		pub, priv := key(t)
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), DNSNames: []string{name + ".bunker.invalid"},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		b.Certificate, err = x509.CreateCertificate(rand.Reader, template, template, ed25519.PublicKey(pub[:]), priv)
		check(t, err)
		f.cert[name] = tls.Certificate{Certificate: [][]byte{b.Certificate}, PrivateKey: priv}
		scope, err := b.Scope()
		check(t, err)
		head.Bindings = append(head.Bindings, policy.Binding{Scope: scope, Phases: policy.Plan | policy.Admission | policy.Invocation | policy.Dispatch,
			Maximum: policy.Limits{InputBytes: 128, ReplyBytes: 64, WallMS: 3000}})
		e.Bindings = append(e.Bindings, b)
	}
	payload, err := head.Payload()
	check(t, err)
	e.Head = sha256.Sum256(payload)
	e.Policy = seal(t, f.owner, payload)
	for i, b := range head.Bindings {
		g := policy.Grant{Network: e.Network, Audience: e.Audience, Head: e.Head, Generation: 1, ID: policy.Digest{byte(i + 1)},
			Issuer: e.Owner, Subject: e.Subject, NotBefore: head.NotBefore, Expires: f.expiry, Permission: b}
		payload, err = g.Payload()
		check(t, err)
		e.Bindings[i].Grant = seal(t, f.owner, payload)
	}
	raw := canonical(t, *e)
	f.pin = sha256.Sum256(raw)
	check(t, os.WriteFile(filepath.Join(dir, "workflow.cbor"), raw, 0600))
	return f
}

func (f *fixture) call(t *testing.T, index int, id byte) Call {
	t.Helper()
	b := f.enroll.Bindings[index]
	scope, err := b.Scope()
	check(t, err)
	q := Call{Domain: "bunker/workflow-call", Version: 1, Network: f.enroll.Network, Audience: f.enroll.Audience, Head: f.enroll.Head,
		Operation: policy.Digest{id}, Binding: b.Name, Target: b.Target, Destination: scope.Destination, Expires: f.expiry,
		Input: privateMarker, ReplyBytes: 64, WallMS: 2500, Owner: f.enroll.Owner, Grant: sha256.Sum256(b.Grant)}
	if index == 2 {
		q.Input = "HEAD"
	}
	return q
}
func (f *fixture) signed(t *testing.T, q Call) []byte {
	t.Helper()
	raw, err := f.agent.ProposeWorkflow(q)
	check(t, err)
	return raw
}
func (f *fixture) approve(t *testing.T, signed []byte) []byte {
	t.Helper()
	reviewed, raw, err := ReviewEmail(t.Context(), f.enroll, signed, wallClock{})
	check(t, err)
	if reviewed.Input != privateMarker || reviewed.Target != "editor" {
		t.Fatal("owner preview changed")
	}
	return seal(t, f.owner, raw)
}

type testClock int64

func (c testClock) Now() time.Time { return time.Unix(int64(c), 0) }

type changingSecond struct {
	now   time.Time
	reads int
}

func (c *changingSecond) Now() time.Time {
	c.reads++
	if c.reads >= 3 {
		return c.now.Add(time.Second)
	}
	return c.now
}

func TestWorkflowEnrollmentCrossesSecond(t *testing.T) {
	f := newFixture(t)
	if _, err := authorize(t.Context(), f.dir, f.enroll, &changingSecond{now: time.Now()}); err != nil {
		t.Fatal("live grant rejected crossing a second", err)
	}
}

func TestWorkflowEnrollmentIndependentGrantExpiry(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	e := &f.enroll
	model := &e.Bindings[0]
	scope, err := model.Scope()
	check(t, err)
	now := time.Now().Unix()
	g := policy.Grant{Network: e.Network, Audience: e.Audience, Head: e.Head, Generation: 1,
		ID: policy.Digest{1}, Issuer: e.Owner, Subject: e.Subject, NotBefore: now - 1, Expires: now + 60,
		Permission: policy.Binding{Scope: scope, Phases: 15, Maximum: policy.Limits{InputBytes: 128, ReplyBytes: 64, WallMS: 3000}}}
	body, err := g.Payload()
	check(t, err)
	model.Grant = seal(t, f.owner, body)
	raw := canonical(t, *e)
	f.pin = sha256.Sum256(raw)
	check(t, os.WriteFile(filepath.Join(f.dir, "workflow.cbor"), raw, 0600))
	before, _, _ := f.open(t)
	q := f.call(t, 0, 1)
	q.Expires = g.Expires
	_, err = before.Do(ctx, "submit", q.Operation, f.signed(t, q))
	check(t, err)
	mail := f.call(t, 1, 2)
	request := f.signed(t, mail)
	approval := f.approve(t, request)
	_, err = before.Do(ctx, "submit", mail.Operation, request)
	check(t, err)
	_, err = before.Do(ctx, "approve", mail.Operation, approval)
	check(t, err)
	op, err := before.inspect(ctx, mail.Operation, request)
	check(t, err)
	check(t, before.change(ctx, op, policy.Dispatch, Queued, storage.WorkflowEntry{
		Phase: Uncertain, Request: request, Approval: approval,
	}))
	// Recreate the service against the same journal exactly at model expiry.
	later := testClock(g.Expires)
	after, err := authorize(ctx, f.dir, *e, later)
	check(t, err)
	after.journal = before.journal
	if _, err := after.Do(ctx, "status", q.Operation, nil); err != ErrDenied {
		t.Fatal("expired model grant still usable")
	}
	_, _, err = ReviewEmail(ctx, *e, request, later)
	check(t, err)
	wire := canonical(t, Dispatch{"bunker/workflow-dispatch", 1, request, approval})
	_, err = VerifyDelivery(ctx, *e, Email, wire, later)
	check(t, err)
	receipt := seal(t, f.receipt[Email], canonical(t, Completion{"bunker/workflow-completion", 1, sha256.Sum256(wire), []byte("sent")}))
	done, err := after.Do(ctx, "reconcile", mail.Operation, receipt)
	if err != nil || done.Phase != Completed || string(done.Reply) != "sent" {
		t.Fatal("unrelated grant expiry blocked email recovery", err)
	}
	model.Grant[len(model.Grant)-1] ^= 1
	if _, err := authorize(ctx, f.dir, *e, later); err != ErrDenied {
		t.Fatal("malformed expired grant trusted")
	}
}

func TestRecipientAuthorization(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	q := f.call(t, 1, 1)
	signed := f.signed(t, q)
	approve := f.approve(t, signed)
	packet := canonical(t, Dispatch{"bunker/workflow-dispatch", 1, signed, approve})
	got, err := VerifyDelivery(ctx, f.enroll, Email, packet, wallClock{})
	if err != nil || got != q {
		t.Fatal("authorized action rejected", err)
	}
	for _, sample := range []struct {
		name  string
		wire  []byte
		clock policy.Clock
	}{
		{Model, packet, wallClock{}}, {Email, packet, testClock(q.Expires)},
		{Email, canonical(t, Dispatch{"bunker/workflow-dispatch", 1, signed, nil}), wallClock{}},
		{Email, append(packet, 0), wallClock{}},
		{Email, canonical(t, Dispatch{"bunker/workflow-dispatch", 1, f.signed(t, f.call(t, 1, 9)), approve}), wallClock{}},
	} {
		if _, err := VerifyDelivery(ctx, f.enroll, sample.name, sample.wire, sample.clock); err == nil {
			t.Fatal("wrong recipient, stale call, malformed or replayed approval accepted")
		}
	}
	if _, _, err := ReviewEmail(ctx, f.enroll, f.signed(t, f.call(t, 2, 2)), wallClock{}); err == nil {
		t.Fatal("review accepted repository input")
	}
}
