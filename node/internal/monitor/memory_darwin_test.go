package monitor

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

// Reordered output with large unrelated counters. None should count twice.
const vmReport = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n" +
	"Pages occupied by compressor: 100000.\n" +
	"Pages speculative: 3000.\n" +
	"File-backed pages: 50000.\n" +
	"Pages wired down: 50000.\n" +
	"Pages stored in compressor: 180000.\n" +
	"Pages inactive: 60000.\n" +
	"Pages purgeable: 30000.\n" +
	"Pages active: 80000.\n" +
	"Pages free:           4096.\n"

func memoryFixture(t *testing.T, text string) darwinMemory {
	t.Helper()
	m, ok := parseVM(text)
	if !ok {
		t.Fatal("missing valid memory counters")
	}
	m.physicalBytes = 8 << 30
	m.pressureBefore, m.pressureAfter = pressureNormal, pressureNormal
	m.freeTarget = 4096
	return m
}

func TestDarwinQueueAccounting(t *testing.T) {
	m := memoryFixture(t, vmReport)
	if m.free*m.pageBytes != 64<<20 {
		t.Fatal("wrong free byte units")
	}
	if got, ok := m.admissionBytes(); !ok || got != 50000*16384 {
		t.Fatalf("file cache cap, got %d", got)
	}
	m.inactive = 30000
	if got, ok := m.admissionBytes(); !ok || got != 30000*16384 {
		t.Fatalf("inactive cap, got %d", got)
	}
	m.inactive = 0
	m.free = 40
	if got, ok := m.admissionBytes(); !ok || got != 0 {
		t.Fatal("counted other queues or underflowed below kernel target")
	}
	m = memoryFixture(t, strings.Replace(vmReport, "16384", "4096", 1))
	if got, ok := m.admissionBytes(); !ok || got != 50000*4096 {
		t.Fatal("4 KiB page scaling")
	}
}

func TestDarwinInvalidQueues(t *testing.T) {
	var out bounded
	reader := io.LimitReader(strings.NewReader(strings.Repeat("x", 16385)), 16385)
	if _, err := io.Copy(&out, reader); err == nil || out.buf.Len() > 16384 {
		t.Fatal("oversized host report accepted")
	}
	for _, bad := range []string{
		"", vmReport + "Pages free: 500.\n", strings.TrimSuffix(vmReport, "Pages free:           4096.\n"),
		strings.Replace(vmReport, "16384", "65536", 1),
		strings.Replace(vmReport, "4096.", "18446744073709551615.", 1),
		strings.Replace(vmReport, "4096.", "-10.", 1),
		strings.Replace(vmReport, "4096.", "4096 bytes", 1),
		strings.Replace(vmReport, "File-backed pages", "Unknown", 1),
	} {
		if _, ok := parseVM(bad); ok {
			t.Fatal("malformed vm_stat accepted")
		}
	}
	for _, modify := range []func(*darwinMemory){
		func(m *darwinMemory) { m.freeTarget = 0 },
		func(m *darwinMemory) { m.freeTarget = 1 << 30 },
		func(m *darwinMemory) { m.wired = 500000 },
		func(m *darwinMemory) { m.compressor = 500000 },
		func(m *darwinMemory) { m.fileBacked = 150000 },
		func(m *darwinMemory) { m.physicalBytes = 0 },
		func(m *darwinMemory) { m.physicalBytes-- },
		func(m *darwinMemory) { m.pressureBefore = 0 },
		func(m *darwinMemory) { m.pressureAfter = 3 },
		func(m *darwinMemory) { m.pressureBefore = pressureWarning; m.pressureAfter = 99 },
	} {
		m := memoryFixture(t, vmReport)
		modify(&m)
		if got, ok := m.admissionBytes(); ok || got != 0 {
			t.Fatal("inconsistent sample credited")
		}
	}
}

func TestDarwinPressureAdmission(t *testing.T) {
	for _, initial := range []uint32{pressureNormal, pressureWarning, pressureCritical} {
		for _, final := range []uint32{pressureNormal, pressureWarning, pressureCritical} {
			m := memoryFixture(t, vmReport)
			m.pressureBefore, m.pressureAfter = initial, final
			free, ok := m.admissionBytes()
			if !ok {
				t.Fatal("known pressure unrecognized")
			}
			limit := settings.Limits{MaxJobs: 1, MemoryBytes: 512 << 20}
			s, err := scheduler.New(limit)
			if err != nil {
				t.Fatal(err)
			}
			sample := scheduler.Sample{ObservedAt: time.Now(), PowerKnown: true, SleepKnown: true, PressureKnown: true,
				FreeMemoryBytes: free, MemoryPressure: free <= scheduler.ControlMemoryBytes, FreeDiskBytes: 1 << 30}
			if err := s.Update(sample); err != nil {
				t.Fatal(err)
			}
			// This only reserves accounting capacity. No guest or memory load.
			reservation, err := s.Reserve(t.Context(), scheduler.Job{ID: "test", MemoryBytes: limit.MemoryBytes})
			if initial != pressureNormal || final != pressureNormal {
				if r := s.Stats(); r.Reason != "memory" || err != scheduler.ErrPaused || reservation != nil {
					t.Fatalf("failed to pause on level %d to %d: %s", initial, final, r.Reason)
				}
			} else {
				if err != nil || free < limit.MemoryBytes+scheduler.ControlMemoryBytes {
					t.Fatalf("normal pressure lost the control reserve: %v", err)
				}
				reservation.Release()
			}
		}
	}
}

func TestDarwinLiveReading(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	m, ok := readDarwinMemory(ctx)
	if !ok {
		t.Fatal("missing OS telemetry")
	}
	budget, ok := m.admissionBytes()
	if !ok || budget > m.physicalBytes {
		t.Fatal("invalid OS memory estimate")
	}
	t.Logf("page size=%d free=%d inactive=%d file-backed=%d target=%d pressure=%d/%d free-only bytes=%d admission bytes=%d",
		m.pageBytes, m.free, m.inactive, m.fileBacked, m.freeTarget, m.pressureBefore, m.pressureAfter, m.free*m.pageBytes, budget)
	cancel()
	if _, ok := readDarwinMemory(ctx); ok {
		t.Fatal("canceled sample accepted")
	}
}
