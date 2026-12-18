package monitor

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"bunker.local/node/internal/scheduler"
	"golang.org/x/sys/unix"
)

const (
	activeClock  = unix.CLOCK_UPTIME_RAW
	elapsedClock = unix.CLOCK_MONOTONIC_RAW
)

// Keep ReadFrom off the method set so os/exec cannot bypass the write cap.
type bounded struct{ buf bytes.Buffer }

func (b *bounded) Write(p []byte) (int, error) {
	if len(p) > 16384-b.buf.Len() {
		return 0, errors.New("host observation overflow")
	}
	return b.buf.Write(p)
}

func readCommand(ctx context.Context, exe string, args ...string) (string, bool) {
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Dir = "/"
	cmd.WaitDelay = 250 * time.Millisecond
	var out bounded
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", false
	}
	return out.buf.String(), true
}

func power(text string) (bool, bool) {
	line, _, _ := strings.Cut(text, "\n")
	switch strings.TrimSpace(line) {
	case "Now drawing from 'AC Power'":
		return false, true
	case "Now drawing from 'Battery Power'", "Now drawing from 'UPS Power'":
		return true, true
	}
	return false, false
}

func onBattery(ctx context.Context) (bool, bool) {
	text, ok := readCommand(ctx, "/usr/bin/pmset", "-g", "batt")
	if !ok {
		return false, false
	}
	return power(text)
}

// XNU exports kern.memorystatus_vm_pressure_level in dispatch/source.h units.
const (
	pressureNormal   = 1
	pressureWarning  = 2
	pressureCritical = 4
)

type darwinMemory struct {
	pageBytes, physicalBytes                                           uint64
	free, inactive, active, speculative, wired, compressor, fileBacked uint64
	freeTarget, pressureBefore, pressureAfter                          uint32
}

// Use a single vm_stat report and its kernel page size. Do not mix queues
// from separate polls or use the page size of a translated process.
func parseVM(text string) (darwinMemory, bool) {
	var m darwinMemory
	header, rest, ok := strings.Cut(text, "\n")
	if !ok {
		return m, false
	}
	switch header {
	case "Mach Virtual Memory Statistics: (page size of 4096 bytes)":
		m.pageBytes = 4096
	case "Mach Virtual Memory Statistics: (page size of 16384 bytes)":
		m.pageBytes = 16384
	default:
		return m, false
	}
	fields := map[string]*uint64{
		"Pages free": &m.free, "Pages inactive": &m.inactive, "Pages active": &m.active,
		"Pages speculative": &m.speculative, "Pages wired down": &m.wired,
		"Pages occupied by compressor": &m.compressor, "File-backed pages": &m.fileBacked,
	}
	seen := 0
	for line := range strings.SplitSeq(rest, "\n") {
		label, raw, found := strings.Cut(line, ":")
		slot, wanted := fields[label]
		if !wanted {
			continue
		}
		digits, suffix := strings.CutSuffix(strings.TrimSpace(raw), ".")
		pages, err := strconv.ParseUint(digits, 10, 32)
		if slot == nil || !found || !suffix || err != nil {
			return darwinMemory{}, false
		}
		*slot = pages
		fields[label] = nil
		seen++
	}
	return m, seen == len(fields)
}

func (m darwinMemory) admissionBytes() (uint64, bool) {
	if m.pageBytes == 0 || m.physicalBytes%m.pageBytes != 0 || m.freeTarget == 0 {
		return 0, false
	}
	// All input page counts are uint32. Widen before summing and check
	// against physical pages before converting the result to bytes.
	total := m.physicalBytes / m.pageBytes
	pageable := m.active + m.inactive + m.speculative
	if pageable+m.free+m.wired+m.compressor > total || m.fileBacked > pageable || uint64(m.freeTarget) > total {
		return 0, false
	}
	// vm_stat free alone tracks a small kernel target even on healthy Macs.
	// Credit only the inactive queue, capped at the size of the file cache.
	// The two counts overlap but their intersection is unknown. This is a
	// reclaim estimate and may require writeback. Never add active, wired,
	// compressed, purgeable or speculative pages to this estimate.
	available := m.free + min(m.inactive, m.fileBacked)
	available -= min(available, uint64(m.freeTarget))
	budget := available * m.pageBytes
	for _, level := range []uint32{m.pressureBefore, m.pressureAfter} {
		switch level {
		case pressureNormal:
		case pressureWarning, pressureCritical:
			// Leave no capacity above the existing control reserve.
			budget = min(budget, scheduler.ControlMemoryBytes)
		default:
			return 0, false
		}
	}
	return budget, true
}

func readDarwinMemory(ctx context.Context) (darwinMemory, bool) {
	const pressure = "kern.memorystatus_vm_pressure_level"
	before, err := unix.SysctlUint32(pressure)
	if err != nil || ctx.Err() != nil {
		return darwinMemory{}, false
	}
	text, ok := readCommand(ctx, "/usr/bin/vm_stat")
	if !ok {
		return darwinMemory{}, false
	}
	m, ok := parseVM(text)
	if !ok {
		return darwinMemory{}, false
	}
	m.pressureBefore = before
	if m.physicalBytes, err = unix.SysctlUint64("hw.memsize"); err != nil {
		return darwinMemory{}, false
	}
	if m.freeTarget, err = unix.SysctlUint32("vm.vm_page_free_target"); err != nil {
		return darwinMemory{}, false
	}
	m.pressureAfter, err = unix.SysctlUint32(pressure)
	return m, err == nil && ctx.Err() == nil
}

func availableMemory(ctx context.Context) (uint64, bool) {
	m, ok := readDarwinMemory(ctx)
	if !ok {
		return 0, false
	}
	return m.admissionBytes()
}
