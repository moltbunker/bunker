//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/wasmapp"
	"golang.org/x/sys/unix"
)

// claimFleet makes the folder of a fleet and returns its lock. The folder
// must not exist yet.
func claimFleet(ctx context.Context, dir string) (*profile.Profile, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return nil, errWasmProfile
	}
	parent, err := privatefs.OpenDir(filepath.Dir(dir))
	if err != nil {
		return nil, errWasmProfile
	}
	defer unix.Close(parent)
	if unix.Mkdirat(parent, filepath.Base(dir), 0700) != nil || unix.Fsync(parent) != nil || !privatefs.RuntimeDir(dir) {
		return nil, errWasmProfile
	}
	return profile.Open(dir)
}

// Exclusively claim the leaf before profile.Open. A retry must never adopt
// an existing profile, even an empty one, or change its provider settings.
func initFleet(ctx context.Context, dir, preset string) (fleetKeys, error) {
	root, err := claimFleet(ctx, dir)
	if err != nil {
		return fleetKeys{}, err
	}
	defer root.Close()
	var keys fleetKeys
	for i := range keys.Providers {
		slot := strconv.Itoa(i + 1)
		keys.Providers[i], err = newFleetMember(ctx, filepath.Join(dir, "primary-"+slot), preset)
		if err != nil {
			return fleetKeys{}, err
		}
		keys.Spares[i], err = newFleetMember(ctx, filepath.Join(dir, "spare-"+slot), preset)
		if err != nil {
			return fleetKeys{}, err
		}
	}
	keys.Observer, err = newFleetMember(ctx, filepath.Join(dir, "observer"), "")
	if err != nil {
		return fleetKeys{}, err
	}
	keys.Reader, err = newFleetMember(ctx, filepath.Join(dir, "reader"), "")
	if err != nil {
		return fleetKeys{}, err
	}
	raw, err := json.Marshal(keys)
	if err != nil || !keys.valid("") {
		return fleetKeys{}, errWasmProfile
	}
	if err := saveFleetFile(ctx, dir, "members.json", raw); err != nil {
		return fleetKeys{}, err
	}
	return keys, root.Close()
}

func newFleetMember(ctx context.Context, path, preset string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	p, err := profile.Open(path)
	if err != nil {
		return "", err
	}
	defer p.Close()
	if !privatefs.RuntimeDir(p.Dir()) {
		return "", errWasmProfile
	}
	db, err := storage.Open(ctx, p.Dir())
	if err != nil {
		return "", err
	}
	defer db.Close()
	id, err := peer.LoadOrCreate(p.Dir())
	if err != nil {
		return "", err
	}
	pub := id.Public()
	if err := errors.Join(db.BindPeer(ctx, pub), id.Close(), db.Shutdown(ctx), p.Close()); err != nil {
		return "", err
	}
	// ManagedLimits takes the profile lock itself. A reader or observer
	// gets no provider capacity.
	if preset != "" {
		if _, err := profile.ManagedLimits(ctx, path, preset, fleetHex(sha256.Sum256(nil))); err != nil {
			return "", err
		}
	}
	return fleetHex([32]byte(pub)), nil
}

func (k fleetKeys) valid(owner string) bool {
	seen := map[string]bool{owner: true}
	for _, s := range []string{k.Reader, k.Observer, k.Providers[0], k.Providers[1], k.Providers[2], k.Spares[0], k.Spares[1], k.Spares[2]} {
		var key [32]byte
		if seen[s] || !readerDigest(s, &key) || !records.ValidIssuer(key[:]) {
			return false
		}
		seen[s] = true
	}
	return true
}

func saveFleetFile(ctx context.Context, dir, name string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !privatefs.RuntimeDir(dir) {
		return errWasmProfile
	}
	root, err := privatefs.OpenDir(dir)
	if err != nil {
		return errWasmProfile
	}
	defer unix.Close(root)
	fd, err := unix.Openat(root, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return errWasmProfile
	}
	f := os.NewFile(uintptr(fd), name)
	if !privatefs.Empty(f) {
		_ = f.Close()
		return errWasmProfile
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Sync(), f.Close(), unix.Fsync(root))
}

// Read only private, bounded regular files. Recheck the opened identity
// after the read. Signed approvals are authenticated separately.
func readFleetFile(dir, name string, limit int64) ([]byte, error) {
	path := filepath.Join(dir, name)
	before, err := os.Lstat(path)
	if err != nil || before.Mode() != 0600 || before.Size() <= 0 || before.Size() > limit {
		return nil, errWasmProfile
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return nil, errWasmProfile
	}
	f, err := privatefs.OpenFile(path)
	if err != nil {
		return nil, errWasmProfile
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) || !privatefs.Empty(f) {
		return nil, errWasmProfile
	}
	raw, err := io.ReadAll(io.LimitReader(f, before.Size()+1))
	if err != nil || int64(len(raw)) != before.Size() {
		return nil, errWasmProfile
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() ||
		after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return nil, errWasmProfile
	}
	return raw, nil
}

// The supervisor holds the writer lock. Publish only a fully synced, valid
// activation for its immutable enrollment. Parallel retries may install the
// same signed envelope, but cannot overwrite an existing decision.
func (f *fleetSpec) activate(ctx context.Context, proof []byte) error {
	if ctx.Err() != nil || f.r.VerifyActivation(proof, f.activation, time.Now()) != nil || !privatefs.RuntimeDir(f.dir) {
		return errWasmProfile
	}
	root, err := privatefs.OpenDir(f.dir)
	if err != nil {
		return errWasmProfile
	}
	defer unix.Close(root)
	stage := ".activation-" + rand.Text()
	fd, err := unix.Openat(root, stage, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return errWasmProfile
	}
	defer unix.Unlinkat(root, stage, 0)
	file := os.NewFile(uintptr(fd), stage)
	if !privatefs.Empty(file) || unix.Fchmod(fd, 0600) != nil {
		_ = file.Close()
		return errWasmProfile
	}
	raw := []byte(hex.EncodeToString(proof))
	_, writeErr := file.Write(raw)
	if errors.Join(writeErr, file.Sync(), file.Close()) != nil {
		return errWasmProfile
	}
	// Input collection or sync may have crossed expiry or a folder change.
	current, err := readFleet(f.dir)
	var opened, visible unix.Stat_t
	if err != nil || current.pin != f.pin || current.keys != f.keys || current.activation != f.activation ||
		unix.Fstat(root, &opened) != nil || unix.Lstat(f.dir, &visible) != nil ||
		opened.Dev != visible.Dev || opened.Ino != visible.Ino || ctx.Err() != nil ||
		current.r.VerifyActivation(proof, current.activation, time.Now()) != nil {
		return errWasmProfile
	}
	const name = "activation.hex"
	if err := privatefs.RenameNew(root, stage, name); err != nil && !errors.Is(err, unix.EEXIST) {
		return errWasmProfile
	}
	if unix.Fsync(root) != nil {
		return errWasmProfile
	}
	saved, err := readFleetFile(f.dir, name, 2*wasmapp.MaxActivationBytes+1)
	if err != nil || !bytes.Equal(bytes.TrimSuffix(saved, []byte{'\n'}), raw) {
		return errWasmProfile
	}
	return nil
}

func readFleet(dir string) (fleetSpec, error) {
	if !privatefs.RuntimeDir(dir) {
		return fleetSpec{}, errWasmProfile
	}
	pins, err := readFleetFile(dir, "pins", 128)
	if err != nil || len(pins) != 128 {
		return fleetSpec{}, errWasmProfile
	}
	signed, err := readSignedRelease(dir)
	if err != nil {
		return fleetSpec{}, err
	}
	return verifiedFleet(dir, string(pins[64:]), string(pins[:64]), signed)
}

func verifiedFleet(dir, pin, owner string, signed []byte) (fleetSpec, error) {
	f := fleetSpec{dir: dir}
	var key [32]byte
	if !readerDigest(owner, &key) || !readerDigest(pin, &f.pin) {
		return fleetSpec{}, errWasmProfile
	}
	now := time.Now()
	r, err := wasmapp.VerifyRelease(signed, key, f.pin, now)
	if err != nil {
		return fleetSpec{}, errWasmProfile
	}
	raw, err := readFleetFile(dir, "members.json", 1024)
	if err != nil || json.Unmarshal(raw, &f.keys) != nil || !f.keys.valid(owner) {
		return fleetSpec{}, errWasmProfile
	}
	canonical, err := json.Marshal(f.keys)
	if err != nil || !bytes.Equal(canonical, raw) {
		return fleetSpec{}, errWasmProfile
	}
	body, err := r.Activation(now)
	if err != nil {
		return fleetSpec{}, errWasmProfile
	}
	f.r, f.activation = r, sha256.Sum256(body)
	if f.place, err = readPlacement(dir); err != nil || !f.place.validSiteWatchers(r) {
		return fleetSpec{}, errWasmProfile
	}
	f.view = fleetView{Owner: owner, Release: pin}
	for i, provider := range r.Providers {
		if fleetHex(provider) != f.keys.Providers[i] {
			return fleetSpec{}, errWasmProfile
		}
		slot := fleetSlot{Slot: i + 1, Provider: f.keys.Providers[i], State: "stopped"}
		if s, ok := r.SpareFor(uint64(i + 1)); ok {
			if fleetHex(s.Key) != f.keys.Spares[i] {
				return fleetSpec{}, errWasmProfile
			}
			slot.Spare = f.keys.Spares[i]
		}
		f.view.Slots[i] = slot
	}
	return f, nil
}

func (f *fleetSpec) approval() []byte {
	raw, err := wasmapp.ReadApproval(filepath.Join(f.dir, "activation.hex"), wasmapp.MaxActivationBytes)
	if err != nil || f.r.VerifyActivation(raw, f.activation, time.Now()) != nil {
		return nil
	}
	return raw
}
