package workflow

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

var errOffline = errors.New("workflow adapter offline")

func (c *connector) connect(ctx context.Context) (*tls.Conn, error) {
	deadline, ok := ctx.Deadline()
	if !ok || !privateDirectory(filepath.Dir(c.path)) {
		return nil, ErrDenied
	}
	var st unix.Stat_t
	err := unix.Lstat(c.path, &st)
	if errors.Is(err, unix.ENOENT) {
		return nil, errOffline
	}
	if err != nil || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Mode&07777 != 0600 {
		return nil, ErrDenied
	}
	raw, err := (&net.Dialer{}).DialContext(ctx, "unix", c.path)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ECONNREFUSED) {
			return nil, errOffline
		}
		return nil, ErrDenied
	}
	verified := false
	defer func() {
		if !verified {
			_ = raw.Close()
		}
	}()
	socket, ok := raw.(*net.UnixConn)
	if !ok || socket.SetDeadline(deadline) != nil {
		return nil, ErrDenied
	}
	descriptor, err := socket.SyscallConn()
	if err != nil {
		return nil, ErrDenied
	}
	var owned bool
	if descriptor.Control(func(fd uintptr) { owned = peerOwned(int(fd)) }) != nil || !owned {
		return nil, ErrDenied
	}
	conn := tls.Client(socket, c.tls)
	if conn.HandshakeContext(ctx) != nil {
		return nil, ErrDenied
	}
	verified = true
	return conn, nil
}

// One bounded binary exchange per connection. No generic HTTP request,
// remote address, automatic retry or credentials are available here.
func exchange(conn *tls.Conn, packet []byte) ([]byte, error) {
	if len(packet) == 0 || len(packet) > 40960 {
		return nil, ErrDenied
	}
	raw := binary.BigEndian.AppendUint32(nil, uint32(len(packet)))
	raw = append(raw, packet...)
	if n, err := conn.Write(raw); err != nil || n != len(raw) {
		return nil, ErrUnavailable
	}
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, ErrUnavailable
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > 32768 {
		return nil, ErrUnavailable
	}
	reply := make([]byte, n)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, ErrUnavailable
	}
	return reply, nil
}
