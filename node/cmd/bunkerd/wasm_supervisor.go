//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/observe"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/profile"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/wasmapp"
)

// Only the supervisor owns child process handles. Each slot has a single
// writer that waits for the previous process to exit before its successor.
type fleetSupervisor struct {
	*fleetSpec
	exe      string
	trace    bool // the clones keep a record of every step, as this node does
	notify   func()
	saw      func(slot int, alive, spare bool) // a clone entered or left service
	alive    [3]bool
	observer *p2p.Host
	reader   *p2p.Host
	closers  []io.Closer
	mu       sync.Mutex
	live     [3]fleetSlot
	settled  bool
	restart  [3]chan struct{}
	// One clone of an agent runs on a node at a time. A spare takes this
	// before it starts.
	spare    chan struct{}
	seeded   chan struct{}
	seedOnce sync.Once
	log      *slog.Logger
	errs     [3]tail // each is written by one child and read after its exit
}

// tail keeps the last bytes that a clone writes to its error output.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	const keep = 4096
	n := len(p)
	p = p[max(0, n-keep):]
	t.b = append(t.b[max(0, len(t.b)+len(p)-keep):], p...)
	return n, nil
}

// lastWords returns the fixed failure code that a clone left. A clone is
// another process, so anything that does not look like a code is dropped.
func (s *fleetSupervisor) lastWords(i int) string {
	code := "unknown"
	for line := range bytes.Lines(s.errs[i].b) {
		var entry struct {
			Msg    string `json:"msg"`
			Reason string `json:"reason"`
		}
		if json.Unmarshal(line, &entry) == nil && entry.Msg == "failed" && failureCode.MatchString(entry.Reason) {
			code = entry.Reason
		}
	}
	return code
}

var failureCode = regexp.MustCompile(`^[a-z][a-z_]{0,63}$`)

// open locks the agent's folder and starts the two outbound-only identities.
// Health checks and the owner's requests never share one, so that a busy
// owner cannot make a healthy clone look dead.
func (f *fleetSpec) open(life context.Context, exe string, log *slog.Logger, notify func(), saw func(slot int, alive, spare bool)) (_ *fleetSupervisor, err error) {
	s := &fleetSupervisor{fleetSpec: f, exe: exe, log: log, notify: notify, saw: saw, live: f.view.Slots, seeded: make(chan struct{}), spare: make(chan struct{}, 1),
		trace: observe.All(life)}
	defer func() {
		if err != nil {
			s.close()
		}
	}()
	lock, err := profile.OpenExisting(f.dir)
	if err != nil {
		return nil, errWasmProfile
	}
	s.closers = append(s.closers, lock)
	// A node asks with its own key. The owner's two keys stay with the owner.
	node := f.place != nil && len(f.place.Nodes) == 0
	watch := f.keys.Observer
	if node {
		watch = f.place.Watch
	}
	if s.observer, err = s.join(life, "observer", watch); err != nil {
		return nil, err
	}
	if !node {
		if s.reader, err = s.join(life, "reader", f.keys.Reader); err != nil {
			return nil, err
		}
	}
	for i := range s.restart {
		s.restart[i] = make(chan struct{}, 1)
		if m := f.mode(i); m != slotElsewhere && m != slotStandby {
			s.live[i].State = "starting"
		}
	}
	return s, nil
}

func (s *fleetSupervisor) join(life context.Context, name, key string) (*p2p.Host, error) {
	p, err := profile.OpenExisting(filepath.Join(s.dir, name))
	if err != nil {
		return nil, errWasmProfile
	}
	s.closers = append(s.closers, p)
	id, err := peer.LoadExisting(p.Dir())
	if err != nil {
		return nil, errIdentity
	}
	s.closers = append(s.closers, id)
	pub := [32]byte(id.Public())
	if fleetHex(pub) != key || storage.CheckStoppedPeer(life, p.Dir(), pub) != nil {
		return nil, errIdentity
	}
	cfg := p2p.Config{Enabled: true, Network: s.r.Network, OutboundOnly: true}
	if s.place != nil {
		cfg.Reach = loopback.Network
	}
	for _, member := range wasmMembers(s.r) {
		cfg.Invited = append(cfg.Invited, member.Key[:])
	}
	h, err := p2p.Start(life, id, cfg)
	if err != nil {
		return nil, errTransport
	}
	s.closers = append(s.closers, h)
	return h, nil
}

// close releases everything in reverse order. Call it after supervise returns.
func (s *fleetSupervisor) close() {
	for _, c := range slices.Backward(s.closers) {
		_ = c.Close()
	}
	s.closers = nil
}

// supervise returns after the last clone has exited. That happens when the
// context ends, the signed release expires or the clock stops being usable.
func (s *fleetSupervisor) supervise(parent context.Context) {
	origin, ok := monitor.ContinuousTime()
	if !ok {
		return
	}
	end := time.Unix(s.r.Expires, 0)
	budget := time.Until(end)
	ctx, cancel := context.WithDeadline(parent, end)
	var workers sync.WaitGroup
	for i := range s.restart {
		workers.Go(func() { s.manage(ctx, i) })
	}
	defer func() { cancel(); workers.Wait() }()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now, ok := monitor.ContinuousTime()
		if !ok || now < origin || now-origin >= budget || time.Now().Unix() < s.r.Issued || !time.Now().Before(end) {
			return
		}
	}
}

// snapshot also reports whether all three clones have been up together since
// the start or the activation, whichever came last.
func (s *fleetSupervisor) snapshot() ([3]fleetSlot, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.live, s.settled
}

func (s *fleetSupervisor) activated() {
	s.mu.Lock()
	s.settled = false
	s.mu.Unlock()
}

// replace asks one clone to restart. It refuses while that clone is already
// on its way up.
func (s *fleetSupervisor) replace(i int) bool {
	s.mu.Lock()
	st := &s.live[i]
	ok := false
	switch st.State {
	case "ready", "serving", "failed", "checking":
		select {
		case s.restart[i] <- struct{}{}:
			st.State, ok = "starting", true
		default:
		}
	}
	s.mu.Unlock()
	if ok {
		s.notify()
	}
	return ok
}

func (s *fleetSupervisor) update(i int, slot fleetSlot) {
	s.mu.Lock()
	changed := s.live[i] != slot
	s.live[i] = slot
	up := func(state string) bool {
		return !slices.ContainsFunc(s.live[:], func(c fleetSlot) bool { return c.State != state })
	}
	s.settled = s.settled || up("ready") || up("serving")
	// A clone is alive from its first checked answer after activation until
	// it leaves service. One missed check is not yet that.
	was := s.alive[i]
	if slot.State != "checking" {
		s.alive[i] = slot.State == "serving"
	}
	now := s.alive[i]
	s.mu.Unlock()
	if was != now && s.saw != nil {
		s.saw(i+1, now, slot.Replacement)
	}
	if changed {
		s.notify()
	}
}

// A process death is conclusive locally. Transient probe failures (including
// a busy worker) are not. Cap consecutive failed boots to avoid a spin loop.
func (s *fleetSupervisor) manage(ctx context.Context, i int) {
	slot := s.view.Slots[i]
	mode := s.mode(i)
	switch mode {
	case slotElsewhere:
		return
	case slotWatch:
		s.look(ctx, i, slot)
		return
	case slotStandby:
		s.stand(ctx, i, slot)
		return
	}
	// A clone on a node fetches from clones on other nodes, whenever those
	// are up. It has no slot 1 here to wait for.
	if i != 0 && mode == slotLocal {
		select {
		case <-ctx.Done():
			return
		case <-s.seeded:
		case <-time.After(12*time.Second + runtime.StartAllowance(int(s.r.Size))): // allow recovery from retained copies
		}
	}
	failures := 0
	for ctx.Err() == nil {
		// A lease belongs to one running clone. It is taken again after
		// every start, from whichever provider then holds the slot.
		slot.State, slot.Lease = "starting", 0
		if slot.Replacement {
			slot.State = "replacing"
		}
		s.update(i, slot)
		started := time.Now()
		manual, healthy := s.serve(ctx, i, &slot, nil)
		if ctx.Err() != nil {
			return
		}
		if (healthy && time.Since(started) >= 30*time.Second) || manual {
			failures = 0
		}
		if !manual {
			failures++
			reason := s.lastWords(i)
			slot.Problem = v1.Clone_PROBLEM_OTHER
			if reason == failureReason(errCheckCapacity) {
				slot.Problem = v1.Clone_PROBLEM_CAPACITY
			}
			s.log.Warn("clone stopped", "agent", filepath.Base(s.dir), "clone", i+1, "reason", reason)
			// Activation requires original primary proofs. Only an activated
			// release can switch to a new identity, and only for this exact slot.
			if mode == slotLocal && slot.Spare != "" && s.approval() != nil {
				slot.Replacement = !slot.Replacement
			}
			if failures >= 5 && mode != slotLocal {
				// Nobody on a node asks for another try, and what the clone
				// waited for may be on its way.
				slot.State, slot.Lease = "failed", 0
				s.update(i, slot)
				select {
				case <-ctx.Done():
					return
				case <-s.restart[i]:
				case <-time.After(32 * time.Second):
				}
			} else if failures >= 5 {
				slot.State, slot.Lease = "failed", 0
				s.update(i, slot)
				select {
				case <-ctx.Done():
					return
				case <-s.restart[i]:
					failures = 0
				}
			} else {
				slot.State, slot.Lease = "replacing", 0
				s.update(i, slot)
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second << (failures - 1)):
				}
			}
		}
		slot.Restarts++
	}
}

func (s *fleetSupervisor) child(i int, replacement bool) (*exec.Cmd, wasmapp.Spare) {
	member := wasmapp.Spare{Slot: uint64(i + 1), Key: s.r.Providers[i], Endpoint: s.r.Endpoints[i]}
	role := "primary"
	if replacement {
		member, _ = s.r.SpareFor(member.Slot)
		role = "spare"
	}
	dir := filepath.Join(s.dir, fmt.Sprintf("%s-%d", role, i+1))
	args := []string{"run", "--wasm-managed", "--profile", dir, "--network", "wasm", "--listen", member.Endpoint,
		"--wasm-owner", s.view.Owner, "--wasm-release", s.view.Release, "--wasm-approval", filepath.Join(s.dir, "release.hex"),
		"--invite", s.keys.Reader, "--invite", s.keys.Observer}
	if s.place != nil {
		// The clones are on different computers. Each also answers the
		// nodes that keep a spare for it and the node it runs on.
		args = append(args, "--reach", "network", "--invite", s.place.Watch)
		for _, w := range s.place.Watchers {
			args = append(args, "--invite", w)
		}
	}
	for _, p := range wasmMembers(s.r) {
		if p.Slot != member.Slot {
			args = append(args, "--invite", fleetHex(p.Key))
		}
	}
	if s.trace {
		args = append(args, "--trace")
	}
	if replacement {
		args = append(args, "--wasm-standby", filepath.Join(s.dir, "activation.hex"))
	} else if i == 0 {
		args = append(args, "--wasm-seed", filepath.Join(s.dir, "agent.wasm"))
	}
	cmd := exec.Command(s.exe, args...)
	cmd.Dir = "/"
	cmd.Env = []string{}
	return cmd, member
}

// The child writes a bounded JSON ready event after worker validation,
// database staging and local control startup. It drains on stdin EOF,
// including an unexpected exit of the supervisor itself. A clone that stands
// in for another one ends, as if asked to, when yield says so.
func (s *fleetSupervisor) serve(ctx context.Context, i int, slot *fleetSlot, yield func(context.Context) bool) (manual, healthy bool) {
	cmd, member := s.child(i, slot.Replacement)
	link, err := cmd.StdinPipe()
	if err != nil {
		return
	}
	defer link.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	defer out.Close()
	s.errs[i] = tail{}
	cmd.Stderr, cmd.WaitDelay = &s.errs[i], 2*time.Second
	if ctx.Err() != nil || cmd.Start() != nil {
		return
	}
	done := make(chan struct{})
	ready := make(chan struct{})
	go func() {
		dec := json.NewDecoder(io.LimitReader(out, 16384))
		for {
			var entry struct {
				Msg string `json:"msg"`
			}
			if dec.Decode(&entry) != nil {
				break
			}
			if entry.Msg == "ready" {
				close(ready)
				break
			}
		}
		_, _ = io.Copy(io.Discard, out)
	}()
	go func() { _ = cmd.Wait(); close(done) }()
	defer func() {
		_ = link.Close()
		select {
		case <-done:
		case <-time.After(7 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}()
	select {
	case <-ctx.Done():
		return
	case <-done:
		return
	case <-time.After(32*time.Second + runtime.StartAllowance(int(s.r.Size))):
		return
	case <-ready:
	}
	misses := 0
	var nextReady time.Time
	for ctx.Err() == nil {
		proof := s.approval()
		interval := 8 * time.Second
		if proof == nil && slot.State == "ready" && healthy && time.Now().Before(nextReady) {
			// Leave the worker free for the owner's initial evidence collection.
			interval = time.Second
		} else if s.check(ctx, member, proof, &slot.Lease) {
			misses = 0
			healthy = true
			slot.Problem = 0
			slot.State = "serving"
			// Every check runs the agent once. A clone that serves is asked
			// again after 30 to 60 s, so that many agents on one computer
			// don't check all at once. A clone that dies is noticed at once.
			interval = steadyCheck + rand.N(steadyCheck)
			if proof == nil {
				slot.State = "ready"
				nextReady = time.Now().Add(25 * time.Second)
				interval = time.Second
			}
			if i == 0 {
				s.seedOnce.Do(func() { close(s.seeded) })
			}
			s.update(i, *slot)
			if yield != nil && yield(ctx) {
				return true, healthy
			}
		} else {
			misses++
			if misses >= 3 {
				return
			}
			interval = 2 * time.Second
			slot.State, slot.Problem = "checking", 0
			s.update(i, *slot)
		}
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-s.restart[i]:
			return true, healthy
		case <-time.After(interval):
		}
	}
	return
}

const steadyCheck = 30 * time.Second

// check asks one clone for its signed lease, for an answer, or for both.
// The owner signs a run once. Inside it a clone counts as up only while it
// holds a lease: its own signature, an hour long at most and never past
// the end of the run, that it still keeps the program and passes the test.
// A lease is renewed in its second half. A clone that lets it end, or that
// never gives one, has failed this check whatever else it answers.
func (s *fleetSupervisor) check(parent context.Context, m wasmapp.Spare, proof []byte, lease *int64) bool {
	contact := p2p.Contact{PublicKey: m.Key[:], Addrs: []string{m.Endpoint}}
	r := s.r
	// A lease that ends with the run is the last one.
	if now := time.Now().Unix(); proof == nil || *lease <= now || *lease < r.Expires && *lease-now < peer.WasmLeaseSeconds/2 {
		ctx, cancel := context.WithTimeout(parent, 5*time.Second)
		claim, err := s.observer.FetchWasmReady(ctx, contact, s.pin)
		cancel()
		if until, e := peer.WasmLease(claim, m.Key, s.pin, r.Component, r.Size, r.Issued, r.Expires, time.Now()); err == nil && e == nil && parent.Err() == nil {
			*lease = until
		} else if proof == nil {
			return false
		}
	}
	if proof == nil {
		return true
	}
	if *lease <= time.Now().Unix() {
		*lease = 0
		return false
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	reply, err := s.observer.QueryWasm(ctx, contact, p2p.WasmRequest{Release: s.pin, Activation: s.activation, Approval: proof, Route: r.Routes[0], Input: r.Probe})
	return err == nil && ctx.Err() == nil && time.Now().Unix() < r.Expires && sha256.Sum256(reply) == r.Expected
}

// look follows a slot whose clones run on other computers. It starts and
// stops nothing. The slot is up while its clone or its spare answers.
func (s *fleetSupervisor) look(ctx context.Context, i int, slot fleetSlot) {
	primary := wasmapp.Spare{Slot: uint64(i + 1), Key: s.r.Providers[i], Endpoint: s.r.Endpoints[i]}
	spare, spared := s.r.SpareFor(primary.Slot)
	var leases [2]int64
	misses := 0
	for ctx.Err() == nil {
		proof := s.approval()
		wait := 8 * time.Second
		up, lease := s.check(ctx, primary, proof, &leases[0]), leases[0]
		stood := false
		if !up && spared && proof != nil {
			up, stood = s.check(ctx, spare, proof, &leases[1]), true
			lease = leases[1]
		}
		switch {
		case up:
			misses = 0
			slot.State, slot.Problem, slot.Replacement, slot.Lease = "serving", 0, stood, lease
			wait = steadyCheck + rand.N(steadyCheck)
			if proof == nil {
				slot.State, wait = "ready", 5*time.Second
			}
		case misses < 2 && (slot.State == "serving" || slot.State == "ready" || slot.State == "checking"):
			// A clone answers one request at a time, so one miss says little.
			misses++
			slot.State, wait = "checking", 2*time.Second
		case slot.State != "starting":
			if slot.State != "replacing" {
				slot.Restarts++
			}
			slot.State, slot.Lease = "replacing", 0
		}
		s.update(i, slot)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

const standCheck = 15 * time.Second

// stand keeps the spare of a slot whose clone runs on another computer. The
// spare is cold. It starts after that clone missed three checks in a row,
// and only once the owner's activation is here. It steps back after the
// clone answered three checks in a row again, so that this node is free for
// the next slot that goes dark.
func (s *fleetSupervisor) stand(ctx context.Context, i int, slot fleetSlot) {
	primary := wasmapp.Spare{Slot: uint64(i + 1), Key: s.r.Providers[i], Endpoint: s.r.Endpoints[i]}
	var lease int64
	answers := func(ctx context.Context) bool {
		proof := s.approval()
		return proof != nil && s.check(ctx, primary, proof, &lease)
	}
	dark := 0
	for ctx.Err() == nil {
		switch {
		case s.approval() == nil || answers(ctx):
			dark = 0
		default:
			dark++
		}
		if dark >= 3 {
			select {
			case s.spare <- struct{}{}:
				s.log.Warn("clone dark elsewhere", "agent", filepath.Base(s.dir), "clone", i+1)
				slot.Replacement, slot.State, slot.Lease = true, "replacing", 0
				s.update(i, slot)
				back := 0
				s.serve(ctx, i, &slot, func(ctx context.Context) bool {
					if answers(ctx) {
						back++
					} else {
						back = 0
					}
					return back >= 3
				})
				<-s.spare
				dark = 0
				slot.Restarts++
				slot.State, slot.Replacement, slot.Lease = "stopped", false, 0
				s.update(i, slot)
			default:
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(standCheck + rand.N(standCheck/3)):
		}
	}
}
