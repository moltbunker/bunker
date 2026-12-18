package build

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/scheduler"
	"golang.org/x/sys/unix"
)

func flightFixture(t *testing.T, session [32]byte) (string, string, int, *os.File, []byte) {
	t.Helper()
	if !bootACLAvailable {
		t.Skip("verified flight workspace requires cgo")
	}
	root := testBootRoot(t)
	stage, err := hvfTempDir(root)
	if err != nil {
		t.Fatal(err)
	}
	slot, err := claimBootSlot(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = slot.Close() })
	fd := int(slot.Fd())
	marker, data, err := armBootFlight(fd, stage, session)
	if err != nil {
		t.Fatal("mark VM in flight", err)
	}
	t.Cleanup(func() { _ = marker.Close() })
	return root, stage, fd, marker, data
}

func TestBootFlightCleanWait(t *testing.T) {
	root, stage, fd, marker, record := flightFixture(t, bootSessionStamp())
	name := filepath.Base(stage)
	flags, err := unix.FcntlInt(marker.Fd(), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("inheritable workspace marker", err)
	}
	if clearFlight(fd, marker, record, name) {
		t.Fatal("reclaimed before stage cleanup")
	}
	if other, _, err := armBootFlight(fd, stage, bootSessionStamp()); err == nil || other != nil {
		t.Fatal("overwrote a possibly active flight")
	}
	if err := os.Remove(stage); err != nil {
		t.Fatal(err)
	}
	if clearFlight(fd, marker, record, "bunker-hvf-0000000000") {
		t.Fatal("accepted a different stage")
	}
	wrong := bytes.Clone(record)
	wrong[len(wrong)-1] ^= 1
	if clearFlight(fd, marker, wrong, name) {
		t.Fatal("accepted a different record")
	}
	if !clearFlight(fd, marker, record, name) || clearFlight(fd, marker, record, name) {
		t.Fatal("expected exactly one cleanup")
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatal("unexpected persistent marker", err)
	}
}

func TestBootFlightAbandoned(t *testing.T) {
	if !bootACLAvailable {
		t.Skip("verified flight workspace requires cgo")
	}
	root := testBootRoot(t)
	slot, err := claimBootSlot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer slot.Close()
	stage, err := hvfTempDir(root)
	if err != nil {
		t.Fatal(err)
	}
	session := bootSessionStamp()
	if session == [32]byte{} {
		t.Log("kernel boot identity unavailable, automatic recovery disabled")
	} else if session != bootSessionStamp() {
		t.Fatal("unstable kernel boot identity")
	}
	marker, record, err := armBootFlight(int(slot.Fd()), stage, session)
	if err != nil {
		t.Fatal(err)
	}
	// Model a guardian that lost both descriptors without observing a
	// direct child exit. A surviving controller removes only its stage.
	if marker.Close() != nil || slot.Close() != nil || os.Remove(stage) != nil {
		t.Fatal("failed to simulate loss")
	}
	for range 2 {
		refuseBootSlot(t, root)
	}
	next, err := hvfTempDir(root)
	if err != nil {
		t.Fatal(err)
	}
	console := vmimage.NewConsole()
	defer console.Discard()
	g, err := startBootGuard(t.Context(), next, console, 1024, [32]byte{1})
	if g != nil {
		g.abort()
		t.Fatal("fresh guardian ignored an earlier uncertain launch")
	}
	if err != ErrEnvironment {
		t.Fatal("unexpected refusal", err)
	}
	if _, err := os.Lstat(next); !os.IsNotExist(err) {
		t.Fatal("unused stage left behind", err)
	}
	data, err := os.ReadFile(filepath.Join(root, flightName))
	if err != nil || !bytes.Equal(data, record) {
		t.Fatal("abandoned flight disappeared", err)
	}
}

func TestBootFlightPanicBeforeWait(t *testing.T) {
	root, stage, fd, marker, record := flightFixture(t, bootSessionStamp())
	flight := bootFlight{marker: marker, record: record}
	// No child is created here. Model panic at the critical interval when
	// the spawn result may exist, but child.Wait has not confirmed exit.
	// The deferred cleanup can still remove the complete empty stage.
	const fault = "before child wait"
	var cleared bool
	func() {
		defer func() {
			if recover() != fault {
				t.Fatal("expected the injected panic")
			}
		}()
		defer func() {
			cleared = flight.finish(fd, stage, os.Remove(stage) == nil)
		}()
		panic(fault)
	}()
	if _, err := os.Lstat(stage); !os.IsNotExist(err) || cleared {
		t.Fatal("incomplete cleanup or accepted uncertain exit", err)
	}
	data, err := os.ReadFile(filepath.Join(root, flightName))
	if err != nil || !bytes.Equal(data, record) {
		t.Fatal("panic cleared the in-flight marker", err)
	}
}

func TestBootFlightPreviousSession(t *testing.T) {
	old, fresh := [32]byte{1}, [32]byte{2}
	for _, test := range []struct {
		name                 string
		prior, now           [32]byte
		stageExists, allowed bool
	}{
		{"same", old, old, false, false},
		{"no-old", [32]byte{}, fresh, false, false},
		{"no-current", old, [32]byte{}, false, false},
		{"unclean-stage", old, fresh, true, false},
		{"new-kernel", old, fresh, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root, stage, fd, marker, data := flightFixture(t, test.prior)
			if marker.Close() != nil {
				t.Fatal("close marker")
			}
			if !test.stageExists && os.Remove(stage) != nil {
				t.Fatal("remove empty stage")
			}
			if recoverBootFlight(fd, test.now) != test.allowed {
				t.Fatal("unexpected boot session decision")
			}
			if test.stageExists {
				if st, err := os.Lstat(stage); err != nil || !st.IsDir() {
					t.Fatal("recovery touched leftover stage")
				}
			}
			saved, err := os.ReadFile(filepath.Join(root, flightName))
			if test.allowed && !os.IsNotExist(err) || !test.allowed && (err != nil || !bytes.Equal(saved, data)) {
				t.Fatal("wrong post-recovery marker state", err)
			}
		})
	}
}

func TestBootFlightUnsafeMarker(t *testing.T) {
	old, fresh := [32]byte{1}, [32]byte{2}
	for _, mode := range []string{"replace", "link", "symlink", "corrupt", "truncated", "permissions", "path", "renamed-workspace"} {
		t.Run(mode, func(t *testing.T) {
			root, stage, fd, marker, data := flightFixture(t, old)
			if err := os.Remove(stage); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, flightName)
			other := filepath.Join(root, "unrelated")
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "replace":
				must(os.Rename(path, other))
				must(os.WriteFile(path, data, 0600))
			case "link":
				must(os.Link(path, other))
			case "symlink":
				must(os.Rename(path, other))
				must(os.Symlink(other, path))
			case "corrupt":
				bad := bytes.Clone(data)
				bad[len(flightVersion)] ^= 1
				must(os.WriteFile(path, bad, 0600))
			case "truncated":
				must(os.WriteFile(path, data[:len(flightVersion)], 0600))
			case "permissions":
				must(os.Chmod(path, 0644))
			case "path":
				must(os.WriteFile(path, flightRecord(old, "../invalid"), 0600))
			case "renamed-workspace":
				must(os.Rename(root, root+"-old"))
				must(os.Mkdir(root, 0700))
				if sameBootSlot(fd, root) {
					t.Fatal("accepted a different workspace")
				}
				if f, _, err := armBootFlight(fd, stage, old); f != nil || err == nil {
					t.Fatal("armed under a different workspace")
				}
				return
			}
			if clearFlight(fd, marker, data, filepath.Base(stage)) {
				t.Fatal("cleared a changed live marker")
			}
			// A byte-identical replacement after restart is indistinguishable
			// from an original marker. While live we still pin the inode.
			if mode != "replace" && recoverBootFlight(fd, fresh) {
				t.Fatal("cleared an unsafe marker")
			}
			if _, err := os.Lstat(path); err != nil {
				t.Fatal("unexpected removal", err)
			}
		})
	}
}

func TestBootFlightCapacityUncertain(t *testing.T) {
	for _, test := range []struct {
		name                  string
		sent, uncertain, hold bool
	}{
		{"before-start", false, true, false},
		{"confirmed-exit", true, false, false},
		{"uncertain-after-start", true, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := capacityFixture(t)
			slot, err := h.capacity.Reserve(context.WithoutCancel(t.Context()), scheduler.Job{
				ID: "test", MemoryBytes: bootHostMemory, StorageBytes: bootStageBytes,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer slot.Release()
			g := &bootGuard{transferred: test.sent, uncertain: test.uncertain, done: make(chan struct{})}
			close(g.done)
			err = releaseBootSlot(slot, g)
			if test.hold {
				if err != ErrEnvironment || h.capacity.Stats().ActiveJobs != 1 {
					t.Fatal("uncertain VM lost its debit", err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				if _, _, err := h.reserve(ctx, bootCapacityBudget(), "another"); err != scheduler.ErrCapacity {
					t.Fatal("recycled an occupied VM slot", err)
				}
			} else if err != nil || h.capacity.Stats().ActiveJobs != 0 {
				t.Fatal("unnecessary capacity retention", err)
			}
		})
	}
}
