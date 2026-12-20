//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/observe"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/privatefs"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
	"golang.org/x/sys/unix"
)

func newAgentHost(ctx context.Context, profile string, net agentNet, log *slog.Logger) (agentSession, error) {
	root := filepath.Join(profile, agentFolder)
	if err := os.Mkdir(root, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, errWasmProfile
	}
	exe, err := os.Executable()
	if err != nil || !privatefs.RuntimeDir(root) {
		return nil, errWasmProfile
	}
	h := &agentHost{root: root, exe: exe, log: log, net: net, creating: make(chan struct{}, 1), free: monitor.AvailableMemory,
		agents: map[[32]byte]*hostedAgent{}, cursor: 1, changed: make(chan struct{})}
	h.life, h.end = context.WithCancel(ctx)
	entries, err := os.ReadDir(root)
	if err != nil {
		h.end()
		return nil, errWasmProfile
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue // the history beside the agents
		}
		a, err := loadAgent(filepath.Join(root, e.Name()))
		if err != nil {
			// Leave the folder alone. One damaged agent must not stop the
			// node or the other agents.
			log.Warn("agent skipped", "reason", "unreadable_record")
			continue
		}
		h.agents[a.id] = a
	}
	h.history = openHistory(root, time.Now)
	if h.net.payments != nil {
		h.runs.Go(h.watchPaidTerms)
	}
	h.runs.Go(func() { h.dataLoop(3*time.Second, 20*time.Second) })
	h.runs.Go(func() {
		beat := time.NewTicker(30 * time.Second)
		defer beat.Stop()
		for {
			select {
			case <-h.life.Done():
				return
			case <-beat.C:
				h.history.beat()
			}
		}
	})
	return h, nil
}

// note records what happened to an agent or to one of its clones. It writes a
// file, so no lock may be held.
func (h *agentHost) note(a *hostedAgent, kind v1.AgentEvent_Kind, slot int, spare bool) {
	h.history.add(&v1.AgentEvent{Kind: kind, Agent: slices.Clone(a.id[:]), Name: a.record.Name, Slot: uint32(slot), Spare: spare})
	h.notify()
}

func (h *agentHost) History() []*v1.AgentEvent { return h.history.History() }

// Resume starts every agent that its owner had left running.
func (h *agentHost) Resume() {
	h.mu.Lock()
	agents := make([]*hostedAgent, 0, len(h.agents))
	for _, a := range h.agents {
		agents = append(agents, a)
	}
	h.mu.Unlock()
	for _, a := range agents {
		if _, err := os.Lstat(filepath.Join(a.dir, agentWishFile)); err != nil || !time.Now().Before(time.Unix(a.record.Expires, 0)) {
			continue
		}
		if h.claim(h.life, a) != nil {
			return
		}
		if h.start(a) != nil {
			h.log.Warn("agent not resumed", "agent", a.record.ID[:16])
		}
		<-a.change
	}
}

// Close may be called more than once. Only the first call is recorded.
func (h *agentHost) Close() {
	h.mu.Lock()
	again := h.closed
	h.closed = true
	h.mu.Unlock()
	h.end()
	h.runs.Wait()
	if !again {
		h.history.add(&v1.AgentEvent{Kind: v1.AgentEvent_KIND_DAEMON_STOPPED})
	}
}

func (h *agentHost) notify() {
	h.mu.Lock()
	h.notifyLocked()
	h.mu.Unlock()
}

func (h *agentHost) notifyLocked() {
	h.cursor++
	close(h.changed)
	h.changed = make(chan struct{})
}

func (h *agentHost) Snapshot() ([]*v1.Agent, uint64, <-chan struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	list := make([]*v1.Agent, 0, len(h.agents))
	for _, a := range h.agents {
		// No event announces expiry, so the first reader after it does.
		if over := now.Unix() >= a.record.Expires && a.run == nil; over != a.expired {
			a.expired = over
			h.notifyLocked()
		}
		list = append(list, a.view())
	}
	slices.SortFunc(list, func(a, b *v1.Agent) int {
		return cmp.Or(cmp.Compare(b.CreatedUnix, a.CreatedUnix), slices.Compare(a.Id, b.Id))
	})
	return list, h.cursor, h.changed
}

func pinBytes(value string) []byte {
	pin, ok := wasmapp.Digest(value)
	if !ok {
		return nil
	}
	return pin[:]
}

var cloneStates = map[string]v1.Clone_State{
	"stopped": v1.Clone_STATE_STOPPED, "starting": v1.Clone_STATE_STARTING, "ready": v1.Clone_STATE_READY,
	"serving": v1.Clone_STATE_SERVING, "checking": v1.Clone_STATE_CHECKING, "replacing": v1.Clone_STATE_REPLACING,
	"failed": v1.Clone_STATE_FAILED,
}

// view needs the host lock.
func (a *hostedAgent) view() *v1.Agent {
	r := a.record
	out := &v1.Agent{Id: a.id[:], Name: r.Name, Owner: pinBytes(r.Owner), Component: pinBytes(r.Component), Release: a.release[:],
		Activation: slices.Clone(a.activation), Routes: slices.Clone(r.Routes), CreatedUnix: uint64(r.Created), ExpiresUnix: uint64(r.Expires), Source: r.Source,
		Follow: a.follow.Follow, Update: a.follow.Update, UpdateBuilt: a.follow.Built}
	out.Id, out.Release = slices.Clone(out.Id), slices.Clone(out.Release)
	out.SiteUrl = a.siteURL
	if a.place != nil {
		out.DataNodes = uint32(len(a.place.Nodes))
	}
	if a.data != nil {
		out.DataEpoch, out.DataHolders, out.DataTold = a.data.record.Epoch, uint32(len(a.data.record.Holders)), uint32(len(a.data.told))
	}
	var live [3]fleetSlot
	settled := false
	if a.run != nil {
		live, settled = a.run.fleet.snapshot()
	}
	ready, serving := 0, 0
	for i := range live {
		c := &v1.Clone{Slot: uint32(i + 1), Provider: pinBytes(a.keys.Providers[i]), Spare: pinBytes(a.keys.Spares[i]), State: v1.Clone_STATE_STOPPED}
		if a.run != nil {
			c.State, c.Replacement, c.Restarts = cloneStates[live[i].State], live[i].Replacement, uint32(live[i].Restarts)
			c.Problem = live[i].Problem
			if end := live[i].Lease; end > time.Now().Unix() && end <= r.Expires &&
				(c.State == v1.Clone_STATE_READY || c.State == v1.Clone_STATE_SERVING || c.State == v1.Clone_STATE_CHECKING) {
				c.LeaseUnix = uint64(end)
			}
		}
		switch c.State {
		case v1.Clone_STATE_READY:
			ready++
		case v1.Clone_STATE_SERVING:
			serving++
		}
		out.Clones = append(out.Clones, c)
	}
	switch {
	case a.run == nil && a.expired:
		out.State = v1.Agent_STATE_EXPIRED
	case a.run == nil && !a.signed:
		out.State = v1.Agent_STATE_PREPARED
	case a.run == nil:
		out.State = v1.Agent_STATE_STOPPED
	case len(a.activation) != 0 && serving == 3:
		out.State = v1.Agent_STATE_SERVING
	case len(a.activation) == 0 && ready == 3:
		out.State = v1.Agent_STATE_READY
	case settled:
		out.State = v1.Agent_STATE_DEGRADED
	default:
		out.State = v1.Agent_STATE_STARTING
	}
	return out
}

func (h *agentHost) show(a *hostedAgent) *v1.Agent {
	h.mu.Lock()
	defer h.mu.Unlock()
	return a.view()
}

// find requires the caller's exact release, so that nobody acts on an agent
// other than the one they reviewed.
func (h *agentHost) find(agent, release [32]byte) (*hostedAgent, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	a, ok := h.agents[agent]
	if !ok {
		return nil, api.ErrAgentMissing
	}
	if a.release != release {
		return nil, api.ErrAgentState
	}
	return a, nil
}

func (h *agentHost) claim(ctx context.Context, a *hostedAgent) error {
	select {
	case a.change <- struct{}{}:
	case <-ctx.Done():
		return api.ErrAgentBusy
	}
	h.mu.Lock()
	known := h.agents[a.id] == a && !h.closed
	h.mu.Unlock()
	if !known {
		<-a.change
		return api.ErrAgentMissing
	}
	return nil
}

// start needs the agent's change slot. The wish is saved before the clones
// run, so a crash in between errs on the side of the owner's decision.
func (h *agentHost) start(a *hostedAgent) error {
	if a.place != nil && a.place.Paid != (h.net.payments != nil) {
		return api.ErrAgentState
	}
	if err := h.paymentGate(h.life, a, "start"); err != nil {
		return err
	}
	h.mu.Lock()
	running := a.run != nil
	h.mu.Unlock()
	if running {
		return nil
	}
	spec, err := readFleet(a.dir)
	if err != nil || spec.pin != a.release {
		return api.ErrAgentState
	}
	ctx, stop := context.WithCancel(h.life)
	// A clone that ends because its agent is being stopped did not go dark.
	saw := func(slot int, alive, spare bool) {
		switch {
		case alive:
			h.note(a, v1.AgentEvent_KIND_CLONE_ALIVE, slot, spare)
		case ctx.Err() == nil:
			h.note(a, v1.AgentEvent_KIND_CLONE_DARK, slot, false)
		}
	}
	fleet, err := spec.open(h.life, h.exe, h.log, h.notify, saw)
	if err != nil {
		stop()
		return err
	}
	if err := saveWish(a.dir); err != nil {
		stop()
		fleet.close()
		return err
	}
	run := &agentRun{fleet: fleet, stop: stop, done: make(chan struct{})}
	if h.net.payments != nil {
		run.paidWake = make(chan struct{}, 1)
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		stop()
		fleet.close()
		return api.ErrAgentState
	}
	a.run = run
	h.runs.Add(1)
	h.notifyLocked()
	h.mu.Unlock()
	// A run is over only when nothing sends the nodes anything any more.
	delivered := make(chan struct{})
	if fleet.place != nil {
		go func() { defer close(delivered); h.deliver(ctx, run) }()
	} else {
		close(delivered)
	}
	go func() {
		defer h.runs.Done()
		defer stop()
		fleet.supervise(ctx)
		ran := ctx.Err() == nil
		stop()
		fleet.close()
		h.mu.Lock()
		a.run = nil
		h.notifyLocked()
		h.mu.Unlock()
		if ran && !time.Now().Before(time.Unix(a.record.Expires, 0)) {
			h.history.add(&v1.AgentEvent{AtUnix: uint64(a.record.Expires), Kind: v1.AgentEvent_KIND_EXPIRED, Agent: slices.Clone(a.id[:]), Name: a.record.Name})
			h.notify()
		}
		<-delivered
		close(run.done)
	}()
	return nil
}

func saveWish(dir string) error {
	path := filepath.Join(dir, agentWishFile)
	if _, err := os.Lstat(path); err == nil {
		return nil
	}
	return saveFleetFile(context.Background(), dir, agentWishFile, []byte("1"))
}

func dropWish(dir string) error {
	if err := os.Remove(filepath.Join(dir, agentWishFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errWasmProfile
	}
	return syncFolder(dir)
}

func syncFolder(dir string) error {
	fd, err := privatefs.OpenDir(dir)
	if err != nil {
		return errWasmProfile
	}
	defer unix.Close(fd)
	return unix.Fsync(fd)
}

// halt needs the change slot. It returns only after every clone has exited.
func (h *agentHost) halt(ctx context.Context, a *hostedAgent) error {
	if err := dropWish(a.dir); err != nil {
		return err
	}
	return h.stopRun(ctx, a)
}

func (h *agentHost) stopRun(ctx context.Context, a *hostedAgent) error {
	h.mu.Lock()
	run := a.run
	h.mu.Unlock()
	if run == nil {
		return nil
	}
	run.stop()
	select {
	case <-run.done:
		return nil
	case <-ctx.Done():
		return api.ErrAgentBusy
	}
}

func (h *agentHost) Enroll(ctx context.Context, agent, release [32]byte, approval []byte) (*v1.Agent, error) {
	a, err := h.find(agent, release)
	if err != nil {
		return nil, err
	}
	if err := h.claim(ctx, a); err != nil {
		return nil, err
	}
	defer func() { <-a.change }()
	if _, err := verifiedFleet(a.dir, a.record.Release, a.record.Owner, approval); err != nil {
		return nil, api.ErrAgentInvalid
	}
	if err := h.paymentGate(ctx, a, "start"); err != nil {
		return nil, err
	}
	h.mu.Lock()
	signed := a.signed
	h.mu.Unlock()
	if signed {
		// A repeated call after a lost reply. Never restart what the owner
		// may have stopped in between.
		return h.show(a), nil
	}
	if err := enrollFleet(ctx, a.dir, a.record.Release, a.record.Owner, approval); err != nil {
		return nil, err
	}
	h.mu.Lock()
	a.signed = true
	h.notifyLocked()
	h.mu.Unlock()
	if err := h.start(a); err != nil {
		return nil, err
	}
	return h.show(a), nil
}

func (h *agentHost) running(agent, release [32]byte) (*hostedAgent, *agentRun, error) {
	a, err := h.find(agent, release)
	if err != nil {
		return nil, nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if a.run == nil {
		return nil, nil, api.ErrAgentState
	}
	return a, a.run, nil
}

func (h *agentHost) Prove(ctx context.Context, agent, release [32]byte) ([32]byte, []byte, error) {
	_, run, err := h.running(agent, release)
	if err != nil {
		return [32]byte{}, nil, err
	}
	f := run.fleet
	signed, err := readSignedRelease(f.dir)
	if err != nil {
		return [32]byte{}, nil, err
	}
	// Only the three original providers can support an activation.
	var claims [3][]byte
	var work sync.WaitGroup
	for i := range claims {
		contact := p2p.Contact{PublicKey: f.r.Providers[i][:], Addrs: []string{f.r.Endpoints[i]}}
		work.Go(func() {
			for ctx.Err() == nil {
				claim, err := f.reader.FetchWasmReady(ctx, contact, release)
				if err == nil {
					claims[i] = claim
					return
				}
				// A clone answers one request at a time, health checks included.
				select {
				case <-ctx.Done():
				case <-time.After(500 * time.Millisecond):
				}
			}
		})
	}
	work.Wait()
	packet, activation, err := f.r.Prepare(signed, claims, time.Now())
	if err != nil || activation != f.activation {
		return [32]byte{}, nil, api.ErrAgentState
	}
	return activation, packet, nil
}

func (h *agentHost) Activate(ctx context.Context, agent, release [32]byte, approval []byte) (*v1.Agent, error) {
	a, err := h.find(agent, release)
	if err != nil {
		return nil, err
	}
	if err := h.claim(ctx, a); err != nil {
		return nil, err
	}
	defer func() { <-a.change }()
	h.mu.Lock()
	run := a.run
	h.mu.Unlock()
	if run == nil {
		return nil, api.ErrAgentState
	}
	if h.net.payments != nil {
		if run.fleet.r.VerifyActivation(approval, run.fleet.activation, time.Now()) != nil {
			return nil, api.ErrAgentInvalid
		}
		if err := h.paymentGate(ctx, a, "activate"); err != nil {
			return nil, err
		}
	}
	if run.fleet.activate(ctx, approval) != nil {
		return nil, api.ErrAgentInvalid
	}
	run.fleet.activated()
	h.mu.Lock()
	a.activation = run.fleet.activation[:]
	h.notifyLocked()
	h.mu.Unlock()
	h.note(a, v1.AgentEvent_KIND_DEPLOYED, 0, false)
	return h.show(a), nil
}

func (h *agentHost) Change(ctx context.Context, agent, release [32]byte, change v1.ChangeAgentRequest_Change, slot int) (*v1.Agent, error) {
	a, err := h.find(agent, release)
	if err != nil {
		return nil, err
	}
	if err := h.claim(ctx, a); err != nil {
		return nil, err
	}
	defer func() { <-a.change }()
	h.mu.Lock()
	ran := a.run != nil
	h.mu.Unlock()
	switch change {
	case v1.ChangeAgentRequest_CHANGE_START:
		// For an agent on nodes this asks every node to run its clone again.
		if err = h.start(a); err == nil && !ran {
			h.note(a, v1.AgentEvent_KIND_STARTED, 0, false)
		}
	case v1.ChangeAgentRequest_CHANGE_STOP:
		// This daemon stops sending the nodes the release first: a node
		// that was told to stop must not be enrolled again a moment later.
		if err = h.halt(ctx, a); err != nil {
			break
		}
		// One node that stays silent would leave a clone answering for an
		// agent shown as stopped. Then the nodes that did stop run again.
		if a.place != nil && a.signed && !h.net.all(ctx, a.place.Nodes, placeStop, agentMessage{Agent: a.id}) {
			if ran {
				_ = h.start(a)
			}
			return nil, api.ErrAgentNode
		}
		if ran {
			h.note(a, v1.AgentEvent_KIND_STOPPED, 0, false)
		}
	case v1.ChangeAgentRequest_CHANGE_RESTART:
		h.mu.Lock()
		run := a.run
		h.mu.Unlock()
		// A clone on a node is restarted by that node.
		if run == nil || a.place != nil || !run.fleet.replace(slot-1) {
			err = api.ErrAgentState
		}
	case v1.ChangeAgentRequest_CHANGE_REMOVE:
		if err := h.paymentGate(ctx, a, "remove"); err != nil {
			return nil, err
		}
		h.mu.Lock()
		last, running := a.view(), a.run != nil
		h.mu.Unlock()
		if running {
			return nil, api.ErrAgentState
		}
		// This record is the only way to stop a clone on a node. It goes
		// when every node has forgotten the agent, or when the run is over
		// and each node forgets by itself.
		// Without the owner's signature no node ran anything.
		if a.place != nil && !h.net.all(ctx, a.place.Nodes, placeDrop, agentMessage{Agent: a.id}) &&
			a.signed && time.Now().Before(time.Unix(a.record.Expires, 0)) {
			return nil, api.ErrAgentNode
		}
		if err := removeAgent(h.root, a.dir); err != nil {
			return nil, err
		}
		h.mu.Lock()
		delete(h.agents, a.id)
		h.notifyLocked()
		h.mu.Unlock()
		h.note(a, v1.AgentEvent_KIND_RETIRED, 0, false)
		return last, nil
	default:
		err = api.ErrAgentInvalid
	}
	if err != nil {
		return nil, err
	}
	return h.show(a), nil
}

// removeAgent first renames the folder, so that an interrupted removal can
// never leave a loadable agent with some of its files missing.
func removeAgent(root, dir string) error {
	gone := filepath.Join(root, ".removed-"+filepath.Base(dir))
	if os.Rename(dir, gone) != nil || syncFolder(root) != nil {
		return errWasmProfile
	}
	return os.RemoveAll(gone)
}

func (h *agentHost) Query(ctx context.Context, agent, release [32]byte, route string, input []byte) (*v1.AgentAnswer, error) {
	a, run, err := h.running(agent, release)
	if err != nil {
		return nil, err
	}
	if err := h.paymentGate(ctx, a, "serve"); err != nil {
		return nil, err
	}
	f := run.fleet
	proof := f.approval()
	if proof == nil {
		return nil, api.ErrAgentState
	}
	if !slices.Contains(f.r.Routes, route) {
		return nil, api.ErrAgentInvalid
	}
	h.mu.Lock()
	h.turn++
	first := int(h.turn % 3)
	h.mu.Unlock()
	// Spread requests over the clones. A clone that is down or busy refuses
	// quickly, and the next one gets the same request.
	slots, _ := f.snapshot()
	for _, serving := range []bool{true, false} {
		for n := range slots {
			i := (first + n) % len(slots)
			if (slots[i].State == "serving") != serving || ctx.Err() != nil {
				continue
			}
			_, member := f.child(i, slots[i].Replacement)
			contact := p2p.Contact{PublicKey: member.Key[:], Addrs: []string{member.Endpoint}}
			// The clone computes the same exchange ID and starts its own
			// record under it, so the two are found from each other.
			var exchange [32]byte
			call, span := observe.Begin(p2p.NoteExchange(ctx, &exchange), "clone.query")
			span.Number("slot", int64(i+1))
			reply, err := f.reader.QueryWasm(call, contact, p2p.WasmRequest{Release: f.pin, Activation: f.activation, Approval: proof, Route: route, Input: input})
			answered := err == nil && reply != nil && ctx.Err() == nil && time.Now().Unix() < f.r.Expires
			if exchange != [32]byte{} {
				span.Word("exchange", hex.EncodeToString(exchange[:16])).Link(observe.TraceID(exchange[:16]), observe.SpanID(exchange[16:24]))
			}
			span.End(queryOutcome(ctx, err, answered))
			if answered {
				return &v1.AgentAnswer{Activation: f.activation[:], Provider: slices.Clone(member.Key[:]), Slot: uint32(i + 1), Reply: reply}, nil
			}
		}
	}
	return nil, api.ErrAgentBusy
}

func agentID(root string, owner []byte, request string) [32]byte {
	sum := sha256.New()
	sum.Write([]byte("bunker/agent-id/v1\x00" + root + "\x00"))
	sum.Write(owner)
	sum.Write([]byte(request))
	return [32]byte(sum.Sum(nil))
}

func agentDir(root string, id [32]byte) string {
	return filepath.Join(root, hex.EncodeToString(id[:8]))
}

// queryOutcome is one word for how a request to one clone ended.
func queryOutcome(ctx context.Context, err error, answered bool) string {
	switch {
	case answered:
		return "ok"
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case late(ctx):
		// The connection gave up at the deadline a moment before the
		// context said so.
		return "timeout"
	case ctx.Err() != nil:
		return "cancelled"
	case errors.Is(err, p2p.ErrBusy):
		return "busy"
	case err == nil:
		return "expired"
	}
	return "refused"
}

// late reports whether the time for the work under ctx is over.
func late(ctx context.Context) bool {
	deadline, ok := ctx.Deadline()
	return ok && !time.Now().Before(deadline)
}
