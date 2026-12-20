//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/wasmapp"
)

// placeRecord is what this node promised a deploying computer. It is
// written once, before the offer leaves. The owner's signed release must
// name exactly these keys and addresses, or it is refused.
type placeRecord struct {
	Version   int       `json:"version"`
	Owner     string    `json:"owner"`
	Agent     string    `json:"agent"`
	Requester string    `json:"requester"` // the daemon that may change this place
	Reader    string    `json:"reader"`
	Observer  string    `json:"observer"`
	Watch     string    `json:"watch"`
	Slots     [3]string `json:"slots"`
	Keys      [3]string `json:"keys"`
	Endpoints [3]string `json:"endpoints"`
	Memory    uint64    `json:"memory"`
	Size      uint32    `json:"size"`
	Created   int64     `json:"created"`
	Until     int64     `json:"until"`
	Paid      bool      `json:"paid,omitempty"`
}

type hostedPlace struct {
	dir    string
	record placeRecord
	id     [32]byte
	// change admits one operation at a time. Hold it before the host lock.
	change chan struct{}

	// The host lock guards these.
	release [32]byte // zero until the owner's release is stored
	r       wasmapp.Release
	run     *agentRun
	upload  []byte // the start of the program, while it arrives
	fed     time.Time
}

// placeHost runs clones on this node for agents that other computers
// deploy. It keeps one rule above all: of one agent, at most one clone runs
// here. A node holds either one clone of an agent or its spares, and a
// supervisor starts one spare at a time.
type placeHost struct {
	life      context.Context
	end       context.CancelFunc
	root, exe string
	ip        string
	// Opens what an owner seals to this node. Nil on a node without one.
	id     *peer.Identity
	first  int // the first port a clone may listen on
	log    *slog.Logger
	free   func(context.Context) (uint64, bool)
	asking chan struct{}

	mu      sync.Mutex
	places  map[[32]byte]*hostedPlace
	uploads int
	runs    sync.WaitGroup
	closed  bool
}

// newPlaceHost reads the places this node holds. listen is the address the
// node itself is reached at. Its clones listen on the ports that follow.
func newPlaceHost(ctx context.Context, dir, listen string, id *peer.Identity, log *slog.Logger) (*placeHost, error) {
	parts := strings.Split(listen, "/")
	if len(parts) < 5 || parts[1] != "ip4" || net.ParseIP(parts[2]).To4() == nil {
		return nil, errTransport
	}
	port, err := strconv.Atoi(parts[4])
	if err != nil || port < 1024 || port+placePorts > 65535 {
		return nil, errTransport
	}
	root := filepath.Join(dir, placeFolder)
	if err := os.Mkdir(root, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, errWasmProfile
	}
	exe, err := os.Executable()
	if err != nil || !privatefs.RuntimeDir(root) {
		return nil, errWasmProfile
	}
	h := &placeHost{root: root, exe: exe, ip: parts[2], first: port + 1, id: id, log: log, free: monitor.AvailableMemory,
		asking: make(chan struct{}, 1), places: map[[32]byte]*hostedPlace{}}
	h.life, h.end = context.WithCancel(ctx)
	entries, err := os.ReadDir(root)
	if err != nil {
		h.end()
		return nil, errWasmProfile
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p, err := loadPlace(filepath.Join(root, e.Name()))
		if err != nil {
			// Leave the folder alone. One damaged place must not stop the
			// node or the other places.
			log.Warn("place skipped", "reason", "unreadable_record")
			continue
		}
		h.places[p.id] = p
	}
	h.runs.Go(func() {
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			h.sweep()
			select {
			case <-h.life.Done():
				return
			case <-tick.C:
			}
		}
	})
	return h, nil
}

func (r placeRecord) valid() bool {
	var key [32]byte
	seen := map[string]bool{}
	distinct := func(s string) bool {
		ok := !seen[s] && readerDigest(s, &key) && records.ValidIssuer(key[:])
		seen[s] = true
		return ok
	}
	if r.Version != 1 || !readerDigest(r.Agent, &key) || !distinct(r.Owner) || !distinct(r.Requester) || !distinct(r.Reader) ||
		!distinct(r.Observer) || !distinct(r.Watch) || r.Created <= 0 || r.Until <= r.Created {
		return false
	}
	primaries, spares := 0, 0
	for i, role := range r.Slots {
		switch role {
		case "":
			if r.Keys[i] != "" || r.Endpoints[i] != "" {
				return false
			}
			continue
		case rolePrimary:
			primaries++
		case roleSpare:
			spares++
		default:
			return false
		}
		if !distinct(r.Keys[i]) || r.Endpoints[i] == "" || seen[r.Endpoints[i]] {
			return false
		}
		seen[r.Endpoints[i]] = true
	}
	// A clone and a spare of one agent would be two clones on one machine.
	return primaries == 1 && spares == 0 || primaries == 0 && spares > 0
}

func loadPlace(dir string) (*hostedPlace, error) {
	raw, err := readFleetFile(dir, placeFile, 4096)
	if err != nil {
		return nil, err
	}
	p := &hostedPlace{dir: dir, change: make(chan struct{}, 1)}
	if json.Unmarshal(raw, &p.record) != nil {
		return nil, errWasmProfile
	}
	canonical, err := json.Marshal(p.record)
	if err != nil || !bytes.Equal(canonical, raw) || !p.record.valid() || !readerDigest(p.record.Agent, &p.id) ||
		placeDir(filepath.Dir(dir), p.id) != dir {
		return nil, errWasmProfile
	}
	if _, err := os.Lstat(filepath.Join(dir, "pins")); errors.Is(err, fs.ErrNotExist) {
		return p, nil
	}
	// A release that no longer verifies has ended. The sweep removes it.
	if spec, err := readFleet(dir); err == nil {
		p.release, p.r = spec.pin, spec.r
	} else {
		p.record.Until = 0
	}
	return p, nil
}

func placeDir(root string, id [32]byte) string {
	return filepath.Join(root, hex.EncodeToString(id[:16]))
}

// sweep forgets offers nobody signed for and places whose run has ended.
func (h *placeHost) sweep() {
	now := time.Now()
	// The place's change slot is held when this is asked the second time,
	// so a request that just enrolled the place is seen.
	over := func(p *hostedPlace) bool {
		pending := p.release == [32]byte{} && now.Unix()-p.record.Created > int64(placePending/time.Second)
		return p.run == nil && (pending || now.Unix() > p.record.Until)
	}
	h.mu.Lock()
	var old []*hostedPlace
	for _, p := range h.places {
		if over(p) {
			old = append(old, p)
		}
		// A program that stopped arriving gives its room back. The
		// deploying computer starts again from the first part.
		if len(p.upload) != 0 && now.Sub(p.fed) > placePending {
			h.uploads -= len(p.upload)
			p.upload = nil
		}
	}
	h.mu.Unlock()
	for _, p := range old {
		select {
		case p.change <- struct{}{}:
			h.mu.Lock()
			still := over(p)
			h.mu.Unlock()
			if still {
				h.remove(p)
			}
			<-p.change
		default:
		}
	}
}

// remove needs the change slot of a place that does not run.
func (h *placeHost) remove(p *hostedPlace) bool {
	h.mu.Lock()
	running := p.run != nil
	h.mu.Unlock()
	if running || removeAgent(h.root, p.dir) != nil {
		return false
	}
	h.mu.Lock()
	if h.places[p.id] == p {
		delete(h.places, p.id)
	}
	h.uploads -= len(p.upload)
	p.upload = nil
	h.mu.Unlock()
	return true
}

// Resume starts the places that ran when the node last stopped.
func (h *placeHost) Resume() {
	h.mu.Lock()
	places := make([]*hostedPlace, 0, len(h.places))
	for _, p := range h.places {
		places = append(places, p)
	}
	h.mu.Unlock()
	for _, p := range places {
		select {
		case p.change <- struct{}{}:
		case <-h.life.Done():
			return
		}
		// Read under the change slot: a stop that arrived while this
		// waited took the wish away, and stays stopped.
		h.mu.Lock()
		enrolled, known := p.release != [32]byte{}, h.places[p.id] == p
		h.mu.Unlock()
		if _, err := os.Lstat(filepath.Join(p.dir, agentWishFile)); err == nil && enrolled && known && time.Now().Unix() < p.record.Until {
			if h.start(p) != nil {
				h.log.Warn("place not resumed", "agent", p.record.Agent[:16])
			}
		}
		<-p.change
	}
}

func (h *placeHost) Close() {
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
	h.end()
	h.runs.Wait()
}

// Place answers one request of an invited deploying computer. A place
// belongs to the daemon that asked for it. Nobody else may change it, and
// nothing runs before the owner's signature names what this node offered.
func (h *placeHost) Place(ctx context.Context, requester []byte, op uint8, body []byte) (uint8, []byte, error) {
	from := hex.EncodeToString(requester)
	switch op {
	case placeAsk:
		if m, err := records.DecodeUnsigned[askMessage](body); err == nil {
			return h.ask(ctx, from, m)
		}
	case placeEnroll:
		if m, err := records.DecodeUnsigned[enrollMessage](body); err == nil {
			return h.changed(ctx, from, m.Agent, func(p *hostedPlace) (uint8, []byte, error) { return h.enroll(ctx, p, m) })
		}
	case placePiece:
		if m, err := records.DecodeUnsigned[pieceMessage](body); err == nil {
			return h.changed(ctx, from, m.Agent, func(p *hostedPlace) (uint8, []byte, error) { return h.piece(ctx, p, m) })
		}
	case placeActivate:
		if m, err := records.DecodeUnsigned[signedMessage](body); err == nil {
			return h.changed(ctx, from, m.Agent, func(p *hostedPlace) (uint8, []byte, error) { return h.activate(ctx, p, m), nil, nil })
		}
	case placeBox:
		if _, err := records.DecodeUnsigned[agentMessage](body); err == nil {
			return h.box()
		}
	case placeData:
		if m, err := records.DecodeUnsigned[dataMessage](body); err == nil {
			return h.changed(ctx, from, m.Agent, func(p *hostedPlace) (uint8, []byte, error) { return h.data(ctx, p, m), nil, nil })
		}
	case placeStop, placeDrop:
		if m, err := records.DecodeUnsigned[agentMessage](body); err == nil {
			status, reply, err := h.changed(ctx, from, m.Agent, func(p *hostedPlace) (uint8, []byte, error) {
				if h.halt(ctx, p) != nil || (op == placeDrop && !h.remove(p)) {
					return placeBusy, nil, nil
				}
				return placeOK, nil, nil
			})
			// Nothing of that agent is here, so nothing of it runs here:
			// an offer that was never signed for is forgotten, and so is
			// a place whose run is over. That is what was asked for.
			h.mu.Lock()
			held := h.places[m.Agent] != nil
			h.mu.Unlock()
			if status == placeRefused && !held {
				status = placeOK
			}
			return status, reply, err
		}
	}
	return placeRefused, nil, nil
}

// changed runs one operation on the place of an agent, for the daemon that
// asked for the place and for nobody else.
func (h *placeHost) changed(ctx context.Context, requester string, agent [32]byte, do func(*hostedPlace) (uint8, []byte, error)) (uint8, []byte, error) {
	h.mu.Lock()
	p := h.places[agent]
	h.mu.Unlock()
	if p == nil || p.record.Requester != requester {
		return placeRefused, nil, nil
	}
	select {
	case p.change <- struct{}{}:
		defer func() { <-p.change }()
	case <-ctx.Done():
		return placeBusy, nil, nil
	}
	h.mu.Lock()
	known := h.places[agent] == p && !h.closed
	h.mu.Unlock()
	if !known {
		return placeRefused, nil, nil
	}
	return do(p)
}

func (h *placeHost) ask(ctx context.Context, requester string, m askMessage) (uint8, []byte, error) {
	var slots [3]string
	if m.Primary > 3 || len(m.Spares) > 3 || (m.Primary == 0) == (len(m.Spares) == 0) {
		return placeRefused, nil, nil
	}
	if m.Primary != 0 {
		slots[m.Primary-1] = rolePrimary
	}
	last := uint64(0)
	for _, s := range m.Spares {
		if s <= last || s > 3 {
			return placeRefused, nil, nil
		}
		slots[s-1], last = roleSpare, s
	}
	now := time.Now().Unix()
	r := wasmapp.Release{Version: 3, Size: m.Size, Memory: m.Memory}
	preset, fits := clonePreset(r)
	record := placeRecord{Version: 1, Owner: fleetHex(m.Owner), Agent: fleetHex(m.Agent), Requester: requester, Reader: fleetHex(m.Reader),
		Observer: fleetHex(m.Observer), Slots: slots, Memory: m.Memory, Size: m.Size, Created: now, Until: m.Until, Paid: m.Paid}
	if m.Agent == [32]byte{} || !records.ValidIssuer(m.Owner[:]) || !records.ValidIssuer(m.Reader[:]) || !records.ValidIssuer(m.Observer[:]) ||
		m.Until <= now || m.Until-now > wasmapp.MaxRunSeconds || m.Size == 0 || m.Size > artifacts.MaxSize ||
		m.Memory == 0 || m.Memory > wasmapp.MaxMemory || m.Memory%(64<<10) != 0 || !fits {
		return placeRefused, nil, nil
	}
	select {
	case h.asking <- struct{}{}:
		defer func() { <-h.asking }()
	case <-ctx.Done():
		return placeBusy, nil, nil
	}
	h.mu.Lock()
	old, count, closed := h.places[m.Agent], len(h.places), h.closed
	h.mu.Unlock()
	if closed {
		return placeBusy, nil, nil
	}
	if old != nil {
		// The same question again gets the same offer. Any other request
		// for this agent would put two of its clones on this machine.
		was := old.record
		record.Watch, record.Keys, record.Endpoints, record.Created = was.Watch, was.Keys, was.Endpoints, was.Created
		h.mu.Lock()
		pending := old.release == [32]byte{}
		h.mu.Unlock()
		if !pending || record != was {
			return placeRefused, nil, nil
		}
		return h.offer(was)
	}
	free, ok := h.free(ctx)
	if !ok {
		return placeBusy, nil, nil
	}
	if need := scheduler.ControlMemoryBytes + cloneRest + cloneWorst(r); count >= maxPlaces || free < need {
		return placeFull, nil, nil
	}
	dir := placeDir(h.root, m.Agent)
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		// An earlier attempt stopped before it had a record.
		if _, err := os.Lstat(filepath.Join(dir, placeFile)); !errors.Is(err, fs.ErrNotExist) || removeAgent(h.root, dir) != nil {
			return placeBusy, nil, nil
		}
	}
	p, err := h.create(ctx, dir, preset, record)
	if err != nil {
		_ = removeAgent(h.root, dir)
		if errors.Is(err, errPlaceFull) {
			return placeFull, nil, nil
		}
		return placeBusy, nil, nil
	}
	p.id = m.Agent
	h.mu.Lock()
	h.places[p.id] = p
	h.mu.Unlock()
	h.log.Info("place offered", "agent", record.Agent[:16], "slots", strings.Join(slots[:], ","))
	return h.offer(p.record)
}

var errPlaceFull = errors.New("no port left for a clone")

func (h *placeHost) create(ctx context.Context, dir, preset string, record placeRecord) (*hostedPlace, error) {
	root, err := claimFleet(ctx, dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	used := map[string]bool{}
	h.mu.Lock()
	for _, p := range h.places {
		for _, e := range p.record.Endpoints {
			used[e] = true
		}
	}
	h.mu.Unlock()
	port := h.first
	for i, role := range record.Slots {
		if role == "" {
			continue
		}
		if record.Keys[i], err = newFleetMember(ctx, filepath.Join(dir, role+"-"+strconv.Itoa(i+1)), preset); err != nil {
			return nil, err
		}
		for ; record.Endpoints[i] == "" && port < h.first+placePorts; port++ {
			addr := fmt.Sprintf("/ip4/%s/tcp/%d", h.ip, port)
			if used[addr] {
				continue
			}
			var config net.ListenConfig
			l, err := config.Listen(ctx, "tcp4", net.JoinHostPort(h.ip, strconv.Itoa(port)))
			if err != nil {
				continue
			}
			_ = l.Close()
			record.Endpoints[i] = addr
		}
		if record.Endpoints[i] == "" {
			return nil, errPlaceFull
		}
	}
	if record.Watch, err = newFleetMember(ctx, filepath.Join(dir, "observer"), ""); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(record)
	if err != nil || !record.valid() {
		return nil, errWasmProfile
	}
	if err := saveFleetFile(ctx, dir, placeFile, raw); err != nil {
		return nil, err
	}
	return &hostedPlace{dir: dir, record: record, change: make(chan struct{}, 1)}, root.Close()
}

func (h *placeHost) offer(record placeRecord) (uint8, []byte, error) {
	var out offerMessage
	out.Watch, _ = wasmapp.Digest(record.Watch)
	for i, role := range record.Slots {
		if role != "" {
			key, _ := wasmapp.Digest(record.Keys[i])
			out.Clones = append(out.Clones, wasmapp.Spare{Slot: uint64(i + 1), Key: key, Endpoint: record.Endpoints[i]})
		}
	}
	raw, err := records.Canonical(out)
	return placeOK, raw, err
}

// enroll stores the owner's signed release if it names exactly what this
// node offered. Asked again, it runs again what was stopped.
func (h *placeHost) enroll(ctx context.Context, p *hostedPlace, m enrollMessage) (uint8, []byte, error) {
	h.mu.Lock()
	release := p.release
	h.mu.Unlock()
	if release != [32]byte{} {
		if release != m.Release {
			return placeRefused, nil, nil
		}
		return h.progress(p)
	}
	record := p.record
	owner, _ := wasmapp.Digest(record.Owner)
	r, err := wasmapp.VerifyRelease(m.Signed, owner, m.Release, time.Now())
	if err != nil || r.Version != 3 || r.Agent != p.id || r.Expires != record.Until || r.Size != record.Size || r.Memory != record.Memory {
		return placeRefused, nil, nil
	}
	keys := fleetKeys{Reader: record.Reader, Observer: record.Observer}
	for i, role := range record.Slots {
		keys.Providers[i] = fleetHex(r.Providers[i])
		spare, _ := r.SpareFor(uint64(i + 1))
		keys.Spares[i] = fleetHex(spare.Key)
		switch {
		case role == rolePrimary && (keys.Providers[i] != record.Keys[i] || r.Endpoints[i] != record.Endpoints[i]),
			role == roleSpare && (keys.Spares[i] != record.Keys[i] || spare.Endpoint != record.Endpoints[i]):
			return placeRefused, nil, nil
		}
	}
	place := fleetPlace{Version: 1, Slots: record.Slots, Watch: record.Watch, Paid: record.Paid}
	named := []string{record.Owner, record.Reader, record.Observer, record.Watch}
	named = append(named, keys.Providers[:]...)
	named = append(named, keys.Spares[:]...)
	for _, w := range m.Watchers {
		if key := fleetHex(w); key != record.Watch {
			if slices.Contains(named, key) {
				return placeRefused, nil, nil
			}
			place.Watchers = append(place.Watchers, key)
		}
	}
	members, err := json.Marshal(keys)
	spread, err2 := json.Marshal(place)
	if err != nil || err2 != nil || !keys.valid(record.Owner) || !place.valid() || !place.validSiteWatchers(r) {
		return placeRefused, nil, nil
	}
	// A crash before the pins left files that nothing reads.
	for _, name := range []string{"members.json", placementFile, "release.hex"} {
		if err := os.Remove(filepath.Join(p.dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return placeBusy, nil, nil
		}
	}
	if saveFleetFile(ctx, p.dir, "members.json", members) != nil || saveFleetFile(ctx, p.dir, placementFile, spread) != nil ||
		enrollFleet(ctx, p.dir, fleetHex(m.Release), record.Owner, m.Signed) != nil {
		return placeBusy, nil, nil
	}
	h.mu.Lock()
	p.release, p.r = m.Release, r
	h.mu.Unlock()
	h.log.Info("place enrolled", "agent", record.Agent[:16])
	return h.progress(p)
}

// progress starts the clones of an enrolled place, unless this node holds
// the first clone and still waits for the program.
func (h *placeHost) progress(p *hostedPlace) (uint8, []byte, error) {
	var out progressMessage
	if p.record.Slots[0] == rolePrimary {
		if _, err := os.Lstat(filepath.Join(p.dir, "agent.wasm")); err != nil {
			h.mu.Lock()
			out = progressMessage{Need: true, Next: uint32(len(p.upload) / placeChunk)}
			h.mu.Unlock()
		}
	}
	if !out.Need {
		// If we missed an extension while offline, allow the placing
		// daemon to send the newer activation ceiling before starting.
		if err := h.start(p); err != nil && (!errors.Is(err, errPaidElapsed) || saveWish(p.dir) != nil) {
			return placeBusy, nil, nil
		}
	}
	raw, err := records.Canonical(out)
	return placeOK, raw, err
}

// piece takes the program in order, one part at a time. Nothing
// of it is kept or run before all of it matches the signed release.
func (h *placeHost) piece(ctx context.Context, p *hostedPlace, m pieceMessage) (uint8, []byte, error) {
	h.mu.Lock()
	enrolled, r, at := p.release != [32]byte{}, p.r, len(p.upload)
	room := h.uploads+len(m.Data) <= placeUploads
	h.mu.Unlock()
	if !enrolled {
		return placeRefused, nil, nil
	}
	_, err := os.Lstat(filepath.Join(p.dir, "agent.wasm"))
	if p.record.Slots[0] != rolePrimary || err == nil || int(m.Index)*placeChunk != at {
		return h.progress(p)
	}
	if len(m.Data) != min(placeChunk, int(r.Size)-at) {
		return placeRefused, nil, nil
	}
	if !room {
		return placeBusy, nil, nil
	}
	var data []byte
	h.mu.Lock()
	p.upload = append(p.upload, m.Data...)
	h.uploads += len(m.Data)
	data, p.fed = p.upload, time.Now()
	h.mu.Unlock()
	if len(data) < int(r.Size) {
		return h.progress(p)
	}
	h.mu.Lock()
	h.uploads -= len(p.upload)
	p.upload = nil
	h.mu.Unlock()
	if r.CheckContent(data) != nil {
		return placeRefused, nil, nil
	}
	// The program gets its name only when all of it is on disk. A write
	// that was cut short leaves a part that the next upload replaces.
	part, whole := filepath.Join(p.dir, "agent.part"), filepath.Join(p.dir, "agent.wasm")
	if err := os.Remove(part); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return placeBusy, nil, nil
	}
	if saveFleetFile(ctx, p.dir, "agent.part", data) != nil || os.Rename(part, whole) != nil || syncFolder(p.dir) != nil {
		return placeBusy, nil, nil
	}
	return h.progress(p)
}

func (h *placeHost) activate(ctx context.Context, p *hostedPlace, m signedMessage) uint8 {
	h.mu.Lock()
	release, run := p.release, p.run
	h.mu.Unlock()
	if release == [32]byte{} || release != m.Release || p.record.Paid != (m.Term != nil) {
		return placeRefused
	}
	approve := func(spec *fleetSpec) error {
		if m.Term != nil {
			if spec.r.VerifyActivation(m.Signed, spec.activation, time.Now()) != nil ||
				savePaidTerm(ctx, p.dir, *m.Term, release, spec.activation, spec.r.Expires, run) != nil {
				return errWasmProfile
			}
			if bytes.Equal(spec.approval(), m.Signed) {
				return nil
			}
		}
		return spec.activate(ctx, m.Signed)
	}
	if run != nil {
		if approve(run.fleet.fleetSpec) != nil {
			return placeRefused
		}
		run.fleet.activated()
		return placeOK
	}
	spec, err := readFleet(p.dir)
	if err != nil {
		return placeRefused
	}
	lock, err := profile.OpenExisting(p.dir)
	if err != nil {
		return placeBusy
	}
	err = approve(&spec)
	if lock.Close() != nil || err != nil {
		return placeRefused
	}
	if p.record.Paid {
		if _, err := os.Lstat(filepath.Join(p.dir, agentWishFile)); err == nil && h.start(p) != nil {
			return placeBusy
		}
	}
	return placeOK
}

// start needs the change slot.
func (h *placeHost) start(p *hostedPlace) error {
	h.mu.Lock()
	running := p.run != nil
	h.mu.Unlock()
	if running {
		return nil
	}
	spec, err := readFleet(p.dir)
	if err != nil || spec.place == nil || len(spec.place.Nodes) != 0 || p.record.Paid != spec.place.Paid {
		return errWasmProfile
	}
	if p.record.Paid {
		until, err := placeDeadline(&spec)
		if err != nil {
			return errWasmProfile
		}
		if time.Now().Unix() >= until {
			return errPaidElapsed
		}
	}
	ctx, stop := context.WithCancel(h.life)
	short := p.record.Agent[:16]
	saw := func(slot int, alive, spare bool) {
		h.log.Info("clone", "agent", short, "clone", slot, "alive", alive, "spare", spare)
	}
	fleet, err := spec.open(h.life, h.exe, h.log, func() {}, saw)
	if err != nil {
		stop()
		return err
	}
	if err := saveWish(p.dir); err != nil {
		stop()
		fleet.close()
		return err
	}
	run := &agentRun{fleet: fleet, stop: stop, done: make(chan struct{})}
	if p.record.Paid {
		run.paidWake = make(chan struct{}, 1)
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		stop()
		fleet.close()
		return errWasmProfile
	}
	p.run = run
	h.runs.Add(1)
	h.mu.Unlock()
	go func() {
		defer h.runs.Done()
		defer stop()
		if p.record.Paid {
			done := make(chan struct{})
			go func() { defer close(done); watchPlaceDeadline(ctx, run) }()
			defer func() { <-done }()
		}
		fleet.supervise(ctx)
		stop()
		fleet.close()
		h.mu.Lock()
		p.run = nil
		h.mu.Unlock()
		close(run.done)
	}()
	return nil
}

// halt needs the change slot. It returns after every clone here has exited.
func (h *placeHost) halt(ctx context.Context, p *hostedPlace) error {
	if err := dropWish(p.dir); err != nil {
		return err
	}
	h.mu.Lock()
	run := p.run
	h.mu.Unlock()
	if run == nil {
		return nil
	}
	run.stop()
	select {
	case <-run.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
