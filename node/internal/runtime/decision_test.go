package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/rpc"
	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"google.golang.org/protobuf/encoding/protowire"
)

func decision(id string, d *wire.Decision) *wire.Result {
	return &wire.Result{RequestId: id, Outcome: &wire.Result_Decision{Decision: d}}
}

func failure(id string, f wire.Failure) *wire.Result {
	return &wire.Result{RequestId: id, Outcome: &wire.Result_Failure{Failure: f}}
}

func TestDecisionAdmission(t *testing.T) {
	for i, change := range []func(*invocationGrant, *wire.Invoke){
		func(g *invocationGrant, _ *wire.Invoke) { g.Workload = [32]byte{} },
		func(g *invocationGrant, _ *wire.Invoke) { g.Component[0] ^= 1 },
		func(_ *invocationGrant, r *wire.Invoke) { r.Component[0] ^= 1 },
		func(_ *invocationGrant, r *wire.Invoke) { r.ComponentSha256[0] ^= 1 },
		func(_ *invocationGrant, r *wire.Invoke) { r.Event.Kind = wire.Event_KIND_MESSAGE },
		func(g *invocationGrant, r *wire.Invoke) {
			r.Event.Kind, g.Event = wire.Event_KIND_COMPLETION, wire.Event_KIND_COMPLETION
			r.Event.CausedBy = &r.RequestId
		},
		func(_ *invocationGrant, r *wire.Invoke) { r.Event.Route = "\xff" },
		func(_ *invocationGrant, r *wire.Invoke) { r.RequestId = "../reserved" },
		func(_ *invocationGrant, r *wire.Invoke) { r.Limits.ReplyBytes++ },
		func(_ *invocationGrant, r *wire.Invoke) { r.Limits.StateBytes++ },
		func(_ *invocationGrant, r *wire.Invoke) { r.Limits.EffectsPerEvent++ },
		func(g *invocationGrant, _ *wire.Invoke) { g.Limits.WallMS = 0 },
		func(g *invocationGrant, _ *wire.Invoke) { g.Limits.WasmMemoryBytes = 0 },
		func(g *invocationGrant, _ *wire.Invoke) { g.Limits.Fuel = 1 },
		func(g *invocationGrant, _ *wire.Invoke) { g.Limits.AmountMicrounits = 1 },
		func(g *invocationGrant, r *wire.Invoke) { g.Limits.InputBytes = 0; r.Event.Payload = []byte("x") },
		func(g *invocationGrant, _ *wire.Invoke) { g.EffectsPerEvent = 1 },
		func(g *invocationGrant, _ *wire.Invoke) {
			g.EffectsPerEvent = 1
			g.Bindings = []effectBinding{{Kind: wire.Effect_KIND_SEND, Name: "dup"}, {Kind: wire.Effect_KIND_TOOL, Name: "dup"}}
		},
	} {
		r := request([]byte("component"), "search", "job")
		g := testGrant(r)
		if !g.accepts(r) {
			t.Fatal("baseline refused")
		}
		change(&g, r)
		if g.accepts(r) {
			t.Fatalf("accepted invalid authority or request %d", i)
		}
	}
}

func TestDecisionGuards(t *testing.T) {
	req := request([]byte("component"), "search", "job")
	g := testGrant(req)
	check := func(r *wire.Result, want error) {
		t.Helper()
		if err := g.validate(req, r); !errors.Is(err, want) {
			t.Fatalf("decision got %v, want %v", err, want)
		}
	}
	check(nil, ErrProtocol)
	check(&wire.Result{RequestId: "job"}, ErrProtocol)
	check(decision("other", &wire.Decision{}), ErrProtocol)
	check(failure("job", wire.Failure(99)), ErrProtocol)
	check(decision("job", &wire.Decision{NextState: []byte{}}), ErrDenied)
	req.Limits.ReplyBytes = 0
	empty := decision("job", &wire.Decision{Reply: []byte{}})
	check(empty, nil)
	if empty.GetDecision().Reply == nil {
		t.Fatal("lost optional empty response")
	}
	check(decision("job", &wire.Decision{Reply: []byte{0}}), ErrOutput)
	req.Limits.StateBytes, g.StateBytes = 1, 1
	check(decision("job", &wire.Decision{NextState: []byte{}}), nil)
	check(decision("job", &wire.Decision{NextState: []byte{1, 2}}), ErrOutput)
	send := &wire.Effect{Kind: wire.Effect_KIND_SEND, Binding: "send", Payload: []byte("hello")}
	effects := func(items ...*wire.Effect) *wire.Result {
		return decision("job", &wire.Decision{Effects: items})
	}
	check(effects(send), ErrOutput)
	req.Limits.EffectsPerEvent, g.EffectsPerEvent = 2, 2
	g.Bindings = []effectBinding{{Kind: wire.Effect_KIND_SEND, Name: "send", PayloadBytes: 5}}
	if !g.accepts(req) {
		t.Fatal("valid send authority refused")
	}
	check(effects(send), nil)
	check(effects(send, send, send), ErrOutput)
	check(effects(send, nil), ErrDenied)
	check(effects(send, &wire.Effect{Kind: wire.Effect_KIND_SEND, Binding: "other"}), ErrDenied)
	check(effects(send, &wire.Effect{Kind: wire.Effect_KIND_SEND, Binding: "SEND"}), ErrDenied)
	for kind := wire.Effect_KIND_SCHEDULE; kind <= wire.Effect_KIND_START_SERVICE; kind++ {
		check(effects(send, &wire.Effect{Kind: kind, Binding: "send"}), ErrDenied)
	}
	g.Bindings[0].PayloadBytes = 4
	check(effects(send), ErrOutput)
	g.Bindings[0].PayloadBytes = 1 << 20
	send.Payload = make([]byte, 1<<19)
	check(effects(send, send), nil)
	send.Payload = append(send.Payload, 0)
	check(effects(send, send), ErrOutput)
}

func TestDecisionDuplicateReplies(t *testing.T) {
	// A normal protobuf decoder would collapse two replies into the last.
	field := func(dst []byte, n protowire.Number, data []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(dst, n, protowire.BytesType), data)
	}
	const generation = 17
	replies := field(field(nil, 2, []byte("first")), 2, []byte("second"))
	res := field(field(nil, 1, []byte("job")), 2, replies)
	frame := field([]byte{8, 1, 16, generation}, 6, res)
	nonce := bytes.Repeat([]byte{1}, 32)
	var in, out buffer
	ready := &wire.Frame{Major: rpc.Major, Generation: generation, Body: &wire.Frame_Ready{Ready: &wire.Ready{Nonce: nonce}}}
	if err := rpc.WriteFrame(&out, ready); err != nil {
		t.Fatal(err)
	}
	out.Write(binary.BigEndian.AppendUint32(nil, uint32(len(frame))))
	out.Write(frame)
	req := request([]byte("component"), "search", "job")
	if got, err := exchange(&in, &out, generation, nonce, testGrant(req), req); got != nil || !errors.Is(err, ErrProtocol) {
		t.Fatal("ambiguous response accepted")
	}
}

func TestDecisionFailureCategories(t *testing.T) {
	req := request([]byte("component"), "search", "job")
	g := testGrant(req)
	for _, tc := range []struct {
		f    wire.Failure
		want outcome
	}{
		{wire.Failure_FAILURE_MALFORMED, neutral}, {wire.Failure_FAILURE_UNSUPPORTED, neutral},
		{wire.Failure_FAILURE_TEMPORARY, neutral}, {wire.Failure_FAILURE_TRAP, violation},
		{wire.Failure_FAILURE_LIMIT, violation}, {wire.Failure_FAILURE_INVALID_ARTIFACT, violation},
	} {
		f := failure("job", tc.f)
		if g.validate(req, f) != nil || classify(f, nil) != tc.want {
			t.Fatalf("misclassified %v", tc.f)
		}
	}
	for _, err := range []error{ErrPressure, ErrIsolation, ErrInvocation, context.Canceled, context.DeadlineExceeded, errBusy} {
		if classify(nil, err) != neutral {
			t.Fatalf("blamed guest for %v", err)
		}
	}
	for _, err := range []error{ErrDenied, ErrOutput, ErrProtocol, ErrWorker, ErrMemory, errors.Join(ErrWatchdog, context.DeadlineExceeded)} {
		if classify(nil, err) != violation {
			t.Fatalf("missed violation for %v", err)
		}
	}
	if classify(decision("job", &wire.Decision{}), nil) != healthy {
		t.Fatal("accepted decision must clear prior strikes")
	}
}

func TestDecisionMemoryPressure(t *testing.T) {
	for _, u := range []processUsage{
		{PeakRSSBytes: workerReservation + 1}, {PeakMemoryBytes: workerReservation + 1}, {OOMKills: 1},
	} {
		if !errors.Is(processLimit(&u), ErrMemory) {
			t.Fatal("process memory violation missed")
		}
	}
	if processLimit(&processUsage{PeakMemoryBytes: workerReservation, PeakRSSBytes: workerReservation}) != nil {
		t.Fatal("charged RSS twice")
	}
	capacity, err := scheduler.New(settings.Limits{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	sample := scheduler.Sample{ObservedAt: time.Now().Add(-time.Second), PowerKnown: true, PressureKnown: true,
		SleepKnown: true, FreeDiskBytes: 2 << 30, FreeMemoryBytes: 2 << 30}
	if err := capacity.Update(sample); err != nil {
		t.Fatal(err)
	}
	unrelated, err := capacity.Reserve(t.Context(), scheduler.Job{ID: "existing", MemoryBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	defer unrelated.Release()
	sample.ObservedAt, sample.MemoryPressure = time.Now(), true
	if err := capacity.Update(sample); err != nil {
		t.Fatal(err)
	}
	req := request([]byte("component"), "search", "job")
	s := &supervisor{}
	g := testGrant(req)
	g.Workload = sha256.Sum256([]byte("rejected"))
	for range 4 {
		if result, err := s.supervise(t.Context(), capacity, g, req); !errors.Is(err, ErrPressure) || result != nil {
			t.Fatalf("pressure got %v", err)
		}
	}
	if stats := capacity.Stats(); stats.ActiveJobs != 1 || stats.MemoryBytes != 1024 || len(s.history.entries) != 0 {
		t.Fatal("pressure affected unrelated work or quarantine")
	}
}
