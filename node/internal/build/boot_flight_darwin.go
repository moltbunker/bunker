package build

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// A guardian may disappear between creating a VM and reaping it. Its flock
// alone cannot protect the next controller. This fixed, exclusive marker
// outlives that process. It never contains a PID, command or project data.
const (
	flightName    = ".bunker-hvf-flight"
	flightVersion = "BKRHVF01"
	flightLimit   = 128
)

// Only a positively identified different kernel boot can rule out a
// surviving VM. Losing access to this sysctl disables automatic recovery.
func bootSessionStamp() [32]byte {
	s, err := unix.Sysctl("kern.bootsessionuuid")
	if err != nil || len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return [32]byte{}
	}
	id, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(id) != 16 || [16]byte(id) == ([16]byte{}) {
		return [32]byte{}
	}
	return sha256.Sum256(id)
}

func flightRecord(session [32]byte, stage string) []byte {
	data := append([]byte(flightVersion), session[:]...)
	data = append(data, stage...)
	sum := sha256.Sum256(data)
	return append(data, sum[:]...)
}

func parseFlight(data []byte) (session [32]byte, stage string, valid bool) {
	if len(data) <= len(flightVersion)+2*sha256.Size || len(data) > flightLimit {
		return
	}
	session = [32]byte(data[len(flightVersion):])
	stage = string(data[len(flightVersion)+sha256.Size : len(data)-sha256.Size])
	valid = guardStageName(stage) && bytes.Equal(data, flightRecord(session, stage))
	return
}

func flightInfo(s unix.Stat_t) bool {
	return s.Mode == unix.S_IFREG|0600 && s.Uid == uint32(os.Geteuid()) && s.Nlink == 1 &&
		s.Size > int64(len(flightVersion)+2*sha256.Size) && s.Size <= flightLimit
}

// Compare the pinned marker with its directory entry and read back the
// bounded contents. Only the guardian holds this file, never the VM.
func loadFlight(root int, marker *os.File) []byte {
	var opened, current unix.Stat_t
	if unix.Fstat(int(marker.Fd()), &opened) != nil || !flightInfo(opened) ||
		unix.Fstatat(root, flightName, &current, unix.AT_SYMLINK_NOFOLLOW) != nil || !flightInfo(current) ||
		current.Ino != opened.Ino || current.Dev != opened.Dev || current.Size != opened.Size {
		return nil
	}
	data := make([]byte, opened.Size)
	if n, err := marker.ReadAt(data, 0); err != nil || n != len(data) {
		return nil
	}
	return data
}

func clearFlight(root int, marker *os.File, record []byte, stage string) bool {
	_, markedStage, ok := parseFlight(record)
	var st unix.Stat_t
	return ok && stage == markedStage &&
		unix.Fstatat(root, stage, &st, unix.AT_SYMLINK_NOFOLLOW) == unix.ENOENT &&
		bytes.Equal(loadFlight(root, marker), record) &&
		unix.Unlinkat(root, flightName, 0) == nil && unix.Fsync(root) == nil
}

// A deferred cleanup also runs on panic, before a named return code is
// assigned. Require positive evidence that no VM can remain. In particular
// neither a zero exit code nor a missing staging directory suffices.
type bootFlight struct {
	marker    *os.File
	record    []byte
	confirmed bool
}

func (f *bootFlight) finish(root int, dir string, clean bool) bool {
	if f.marker == nil {
		return clean
	}
	cleared := f.confirmed && clean && sameBootSlot(root, filepath.Dir(dir)) &&
		clearFlight(root, f.marker, f.record, filepath.Base(dir))
	return f.marker.Close() == nil && cleared
}

// Under the workspace flock, refuse a live, malformed or ambiguous flight.
// Both a changed session and a missing stage are required. If the controller
// also died and left files behind, an operator needs to inspect that stage.
func recoverBootFlight(root int, session [32]byte) bool {
	var st unix.Stat_t
	err := unix.Fstatat(root, flightName, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err == unix.ENOENT {
		return true
	}
	if err != nil || !flightInfo(st) || session == [32]byte{} {
		return false
	}
	fd, err := unix.Openat(root, flightName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return false
	}
	marker := os.NewFile(uintptr(fd), flightName)
	defer marker.Close()
	data := loadFlight(root, marker)
	old, stage, ok := parseFlight(data)
	return ok && old != [32]byte{} && old != session &&
		clearFlight(root, marker, data, stage)
}

// Call under the same flock that spans the direct-child wait and cleanup.
// Even a partial write keeps the workspace fenced, since the next observer
// cannot tell which step was interrupted.
func armBootFlight(root int, dir string, session [32]byte) (*os.File, []byte, error) {
	stage := filepath.Base(dir)
	if !guardStageName(stage) || !sameBootSlot(root, filepath.Dir(dir)) {
		return nil, nil, ErrEnvironment
	}
	const flags = unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_CREAT | unix.O_EXCL
	fd, err := unix.Openat(root, flightName, flags, 0600)
	if err != nil {
		return nil, nil, ErrEnvironment
	}
	marker := os.NewFile(uintptr(fd), flightName)
	data := flightRecord(session, stage)
	if n, err := marker.Write(data); err != nil || n != len(data) || marker.Sync() != nil ||
		unix.Fsync(root) != nil || !bytes.Equal(loadFlight(root, marker), data) {
		marker.Close()
		return nil, nil, ErrEnvironment
	}
	return marker, data, nil
}
