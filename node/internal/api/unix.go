// Package api serves authenticated local management over private Unix sockets.
// An OS peer check and one-use proofs are required independently.
package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/credentials"
)

var ErrLocal = errors.New("private control endpoint unavailable")

type endpoint struct {
	dir, path, profile string
}

func owned(path string, mode os.FileMode) bool {
	st, err := os.Lstat(path)
	if err != nil || st.Mode() != mode {
		return false
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && (mode.IsDir() || stat.Nlink == 1)
}

// ControlSocketAbsent permits automatic bootstrap only when a missing
// endpoint is certain. An unsafe or unresponsive socket is not absent.
func ControlSocketAbsent(dir string) bool {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return false
	}
	if _, err := os.Lstat(dir); err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	ep, err := locate(dir, false)
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	_, err = os.Lstat(ep.path)
	return errors.Is(err, os.ErrNotExist)
}

func locate(dir string, create bool) (endpoint, error) {
	var ep endpoint
	if !filepath.IsAbs(dir) || !owned(filepath.Clean(dir), os.ModeDir|0700) {
		return ep, ErrLocal
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || !owned(real, os.ModeDir|0700) {
		return ep, ErrLocal
	}
	id := sha256.Sum256([]byte(real))
	ep.dir = real
	ep.profile = hex.EncodeToString(id[:])
	base := real
	if len(filepath.Join(real, "control.sock")) > 102 {
		// sockaddr_un has a small platform-specific path limit. Use a short
		// private, profile-specific directory when the profile would overflow.
		tmp, err := filepath.EvalSymlinks("/tmp")
		if err != nil {
			return endpoint{}, ErrLocal
		}
		info, err := os.Lstat(tmp)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSticky == 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
			return endpoint{}, ErrLocal
		}
		base = filepath.Join(tmp, fmt.Sprintf("bunker-%d-%x", os.Geteuid(), id[:16]))
		if create {
			if err := os.Mkdir(base, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return endpoint{}, ErrLocal
			}
		}
		if !owned(base, os.ModeDir|0700) {
			if _, err := os.Lstat(base); !create && errors.Is(err, os.ErrNotExist) {
				return endpoint{}, errors.Join(ErrLocal, os.ErrNotExist)
			}
			return endpoint{}, ErrLocal
		}
	}
	ep.path = filepath.Join(base, "control.sock")
	if len(ep.path) > 102 {
		return endpoint{}, ErrLocal
	}
	return ep, nil
}

// listen requires the caller to hold the profile writer lock. Only an owned
// socket left by a prior daemon is eligible for stale-entry replacement.
func (ep endpoint) listen() (*net.UnixListener, error) {
	if _, err := os.Lstat(ep.path); err == nil {
		if !owned(ep.path, os.ModeSocket|0600) || os.Remove(ep.path) != nil {
			return nil, ErrLocal
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, ErrLocal
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: ep.path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("%w: listen for control: %w", ErrLocal, err)
	}
	l.SetUnlinkOnClose(true)
	if os.Chmod(ep.path, 0600) != nil || !owned(ep.path, os.ModeSocket|0600) {
		_ = l.Close()
		return nil, ErrLocal
	}
	return l, nil
}

type secret [32]byte

// A missing credential is provisioned only on the daemon side. A symlink,
// malformed file or unsafe permission never triggers automatic replacement.
func (ep endpoint) key(role string, create bool) (secret, error) {
	var k secret
	if harnessRole(role) && !create {
		parent, err := ep.key("cli", false)
		if err != nil {
			return k, err
		}
		defer clear(parent[:])
		return harnessKey(parent, role), nil
	}
	if !owned(ep.dir, os.ModeDir|0700) {
		return k, ErrLocal
	}
	if role != "cli" && role != "desktop" && role != "lifecycle" {
		return k, ErrLocal
	}
	name := filepath.Join(ep.dir, "control-"+role+".key")
	if _, err := os.Lstat(name); create && errors.Is(err, os.ErrNotExist) {
		f, err := os.CreateTemp(ep.dir, ".control-key-*")
		if err != nil {
			return k, ErrLocal
		}
		defer os.Remove(f.Name())
		var fresh secret
		rand.Read(fresh[:])
		defer clear(fresh[:])
		_, writeErr := f.Write(fresh[:])
		if errors.Join(writeErr, f.Sync(), f.Close()) != nil || os.Link(f.Name(), name) != nil || os.Remove(f.Name()) != nil {
			return k, ErrLocal
		}
		dir, err := os.Open(ep.dir)
		if err != nil || errors.Join(dir.Sync(), dir.Close()) != nil {
			return k, ErrLocal
		}
	}
	if !owned(name, 0600) {
		return k, ErrLocal
	}
	f, err := os.OpenFile(name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return k, ErrLocal
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Mode() != 0600 || st.Size() != int64(len(k)) {
		return k, ErrLocal
	}
	stat := st.Sys().(*syscall.Stat_t)
	if stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		return k, ErrLocal
	}
	if _, err := io.ReadFull(f, k[:]); err != nil || k == (secret{}) {
		clear(k[:])
		return secret{}, ErrLocal
	}
	return k, nil
}

// Each server connection gets its own unpredictable ID. A challenge cannot
// be redeemed on a different connection, even by another client of this UID.
type localPeer struct {
	recovery   recoveryPeer
	uid        uint32
	connection [16]byte
}

func (localPeer) AuthType() string { return "bunker-unix-v1" }

type localCredentials struct{}

func (localCredentials) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "bunker-unix-v1"}
}
func (localCredentials) Clone() credentials.TransportCredentials { return localCredentials{} }
func (localCredentials) OverrideServerName(string) error         { return ErrLocal }
func (localCredentials) ClientHandshake(ctx context.Context, _ string, c net.Conn) (net.Conn, credentials.AuthInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return accept(c)
}
func (localCredentials) ServerHandshake(c net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return accept(c)
}

type limitedListener struct {
	*net.UnixListener
	slots chan struct{}
}
type limitedConn struct {
	*net.UnixConn
	close func() error
}

func (c *limitedConn) Close() error { return c.close() }
func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConn{c, sync.OnceValue(func() error { err := c.Close(); <-l.slots; return err })}, nil
		default:
			_ = c.Close()
		}
	}
}
func accept(c net.Conn) (net.Conn, credentials.AuthInfo, error) {
	sock, ok := c.(syscall.Conn)
	if !ok {
		return nil, nil, ErrLocal
	}
	if _, ok := c.RemoteAddr().(*net.UnixAddr); !ok {
		return nil, nil, ErrLocal
	}
	raw, err := sock.SyscallConn()
	if err != nil {
		return nil, nil, ErrLocal
	}
	var uid uint32
	var issue error
	if raw.Control(func(fd uintptr) { uid, issue = peerUID(int(fd)) }) != nil || issue != nil || uid != uint32(os.Geteuid()) {
		return nil, nil, ErrLocal
	}
	p := localPeer{uid: uid}
	// Failure to bind an OS process disables terminal recovery only.
	if _, server := c.(*limitedConn); server {
		_ = raw.Control(func(fd uintptr) { p.recovery = captureRecoveryPeer(int(fd)) })
	}
	rand.Read(p.connection[:])
	return c, p, nil
}
