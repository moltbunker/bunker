package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
)

const (
	agentHistoryFile = "history.log"
	// The file is cut back to the newest events when it holds twice as many.
	agentHistoryKeep = rpc.MaxAgentEvents
	agentHistoryLine = 512
)

// agentHistory is what this daemon saw happen to its agents: one line of JSON
// for each event, oldest first. It is a record for the owner to read, never an
// input to a decision. A line that can't be read is skipped.
type agentHistory struct {
	mu     sync.Mutex
	path   string
	events []*v1.AgentEvent
	lines  int
	now    func() time.Time
}

type historyLine struct {
	At    uint64 `json:"t"`
	Kind  int32  `json:"k"`
	Agent string `json:"a,omitempty"`
	Name  string `json:"n,omitempty"`
	Slot  uint32 `json:"s,omitempty"`
	Spare bool   `json:"r,omitempty"`
}

// openHistory reads the record in dir and notes that the daemon started. If
// the last daemon left no word that it stopped, it ended when the file was
// last touched, and every clone with it.
func openHistory(dir string, now func() time.Time) *agentHistory {
	h := &agentHistory{path: filepath.Join(dir, agentHistoryFile), now: now}
	var touched time.Time
	if file, err := os.OpenFile(h.path, os.O_RDONLY|unix.O_NOFOLLOW, 0); err == nil {
		if info, err := file.Stat(); err == nil && info.Mode().IsRegular() {
			touched = info.ModTime()
			lines := bufio.NewReaderSize(file, agentHistoryLine)
			for {
				raw, err := lines.ReadSlice('\n')
				if errors.Is(err, bufio.ErrBufferFull) {
					// Too long to be ours. Drop the rest of that line too.
					for errors.Is(err, bufio.ErrBufferFull) {
						_, err = lines.ReadSlice('\n')
					}
					h.lines++
					if err != nil {
						break
					}
					continue
				}
				if err != nil {
					break // the end, or a last line that was cut short
				}
				h.lines++
				var l historyLine
				if json.Unmarshal(raw, &l) != nil {
					continue
				}
				id, err := hex.DecodeString(l.Agent)
				e := &v1.AgentEvent{AtUnix: l.At, Kind: v1.AgentEvent_Kind(l.Kind), Agent: id, Name: l.Name, Slot: l.Slot, Spare: l.Spare}
				if len(id) == 0 {
					e.Agent = nil
				}
				if last := h.last(); err != nil || rpc.CheckAgentEvent(e) != nil || (last != nil && e.AtUnix < last.AtUnix) {
					continue
				}
				h.events = append(h.events, e)
			}
		}
		file.Close()
	}
	h.trim()
	if last := h.last(); last != nil && last.Kind != v1.AgentEvent_KIND_DAEMON_STOPPED && last.Kind != v1.AgentEvent_KIND_DAEMON_LOST {
		h.add(&v1.AgentEvent{AtUnix: uint64(max(touched.Unix(), 0)), Kind: v1.AgentEvent_KIND_DAEMON_LOST})
	}
	h.add(&v1.AgentEvent{Kind: v1.AgentEvent_KIND_DAEMON_STARTED})
	return h
}

func (h *agentHistory) last() *v1.AgentEvent {
	if len(h.events) == 0 {
		return nil
	}
	return h.events[len(h.events)-1]
}

func (h *agentHistory) trim() {
	if extra := len(h.events) - agentHistoryKeep; extra > 0 {
		h.events = append(h.events[:0:0], h.events[extra:]...)
	}
}

// add records one event at the current time, or at e.AtUnix if that is set.
// Times never go backwards, whatever the clock does. A record that can't be
// written is still kept in memory until the daemon stops.
func (h *agentHistory) add(e *v1.AgentEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if e.AtUnix == 0 {
		e.AtUnix = uint64(max(h.now().Unix(), 1))
	}
	if last := h.last(); last != nil && e.AtUnix < last.AtUnix {
		e.AtUnix = last.AtUnix
	}
	if rpc.CheckAgentEvent(e) != nil {
		return
	}
	h.events = append(h.events, e)
	h.trim()
	if h.lines >= 2*agentHistoryKeep {
		h.rewrite()
		return
	}
	file, err := os.OpenFile(h.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return
	}
	if _, err := file.Write(historyBytes(e)); err == nil {
		h.lines++
	}
	file.Close()
}

func historyBytes(e *v1.AgentEvent) []byte {
	line, _ := json.Marshal(historyLine{At: e.AtUnix, Kind: int32(e.Kind), Agent: hex.EncodeToString(e.Agent), Name: e.Name, Slot: e.Slot, Spare: e.Spare})
	return append(line, '\n')
}

// rewrite replaces the file with the events in memory. The lock is held.
func (h *agentHistory) rewrite() {
	var out []byte
	for _, e := range h.events {
		out = append(out, historyBytes(e)...)
	}
	next := h.path + ".next"
	if err := os.WriteFile(next, out, 0600); err != nil {
		return
	}
	if os.Rename(next, h.path) != nil {
		_ = os.Remove(next)
		return
	}
	h.lines = len(h.events)
}

// beat marks that the daemon still runs, so that a daemon which ends without
// a word is known to have run until about then.
func (h *agentHistory) beat() {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	if err := os.Chtimes(h.path, now, now); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return
	}
}

// History returns copies, oldest first.
func (h *agentHistory) History() []*v1.AgentEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*v1.AgentEvent, len(h.events))
	for i, e := range h.events {
		out[i] = proto.Clone(e).(*v1.AgentEvent)
	}
	return out
}
