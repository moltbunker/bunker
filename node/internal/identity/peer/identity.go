//go:build darwin || linux

package peer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

const (
	directory = "peer-identity"
	seedFile  = "seed"
	pinFile   = "public"
)

var (
	ErrUnsafe  = errors.New("unsafe peer identity location")
	ErrCorrupt = errors.New("invalid or incomplete peer identity")
)

// LoadOrCreate accepts an existing profile.Dir(). The daemon must already
// hold that profile's exclusive lock. Missing members never trigger rotation.
func LoadOrCreate(dir string) (*Identity, error) {
	return loadProfileIdentity(dir, true)
}

// LoadExisting never provisions a replacement when a previous boot pinned
// this profile's identity.
func LoadExisting(dir string) (*Identity, error) { return loadProfileIdentity(dir, false) }

func loadProfileIdentity(dir string, create bool) (*Identity, error) {
	root, err := openProfile(dir)
	if err != nil {
		return nil, err
	}
	defer unix.Close(root)

	fd, err := openDirectory(root, directory)
	if errors.Is(err, unix.ENOENT) && create {
		if err := initialize(root); err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, fmt.Errorf("initialize provider peer: %w", err)
		}
		// A concurrent creator may have won the atomic rename. Only return
		// keys loaded from the final directory, never a losing staged key.
		fd, err = openDirectory(root, directory)
	}
	if err != nil {
		return nil, fmt.Errorf("open provider peer: %w", err)
	}
	defer unix.Close(fd)

	var seed [ed25519.SeedSize]byte
	defer clear(seed[:])
	var pin [ed25519.PublicKeySize]byte
	if err := readExact(fd, seedFile, seed[:]); err != nil {
		return nil, err
	}
	if err := readExact(fd, pinFile, pin[:]); err != nil {
		return nil, err
	}
	if seed == [ed25519.SeedSize]byte{} {
		return nil, ErrCorrupt
	}
	key := ed25519.NewKeyFromSeed(seed[:])
	if !bytes.Equal(key[ed25519.SeedSize:], pin[:]) {
		clear(key)
		return nil, ErrCorrupt
	}
	return &Identity{state: &keyState{private: key}}, nil
}

// Publish both files as one directory entry, without replacing an existing
// directory, link or file. Interrupted staging directories are never loaded.
func initialize(root int) error {
	stage := ".peer-" + rand.Text()
	if err := unix.Mkdirat(root, stage, 0o700); err != nil {
		return err
	}
	fd, err := openDirectory(root, stage)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	installed := false
	var created []string
	defer func() {
		if installed {
			return
		}
		// Only remove files we exclusively created under our random staging
		// descriptor. Never recursively remove an unknown directory.
		for _, name := range created {
			_ = unix.Unlinkat(fd, name, 0)
		}
		_ = unix.Unlinkat(root, stage, unix.AT_REMOVEDIR)
	}()

	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate peer key: %w", err)
	}
	defer clear(key)
	for _, file := range []struct {
		name string
		data []byte
	}{
		{seedFile, key[:ed25519.SeedSize]}, {pinFile, pub},
	} {
		f, err := unix.Openat(fd, file.name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
		if err != nil {
			return err
		}
		created = append(created, file.name)
		if err := writeAndClose(f, file.data); err != nil {
			return err
		}
	}
	if err := unix.Fsync(fd); err != nil {
		return err
	}
	if err := install(root, stage); err != nil {
		return err
	}
	installed = true
	return unix.Fsync(root)
}
