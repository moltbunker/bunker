//go:build darwin || linux

package tor

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// socketPair is private to the daemon and Tor. The sole descriptor inherited
// across exec is the explicit child endpoint passed as fd 3.
func socketPair() (net.Conn, *os.File, error) {
	syscall.ForkLock.RLock()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err == nil {
		unix.CloseOnExec(pair[0])
		unix.CloseOnExec(pair[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, errOffline
	}
	parent := os.NewFile(uintptr(pair[0]), "tor-parent")
	child := os.NewFile(uintptr(pair[1]), "tor-child")
	defer parent.Close()
	conn, err := net.FileConn(parent)
	if err != nil {
		child.Close()
		return nil, nil, errOffline
	}
	return conn, child, nil
}

// Offline scopes one Tor process to one authenticated reader stream.
// Neither the client nor the guest can choose a command, config or target.
func Offline(ctx context.Context, port int, serve func(context.Context, string) error) error {
	if ctx.Err() != nil || port < 1024 || port > 65535 {
		return errOffline
	}
	dir, err := os.MkdirTemp("", "bunker-tor-")
	if err != nil {
		return errOffline
	}
	defer os.RemoveAll(dir)
	// Never load an installed torrc, default torrc or an existing profile.
	empty := filepath.Join(dir, "torrc")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		return errOffline
	}
	controller, child, err := socketPair()
	if err != nil {
		return err
	}
	defer controller.Close()
	path := "/usr/bin/tor"
	if runtime.GOOS == "darwin" {
		path = "/opt/homebrew/bin/tor"
	}
	session, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(session, path, "--defaults-torrc", empty, "-f", empty,
		"--DisableNetwork", "1", "--PublishHidServDescriptors", "0", "--SocksPort", "0",
		"--ClientOnly", "1", "--AvoidDiskWrites", "1", "--DataDirectory", dir, "--__OwningControllerFD", "3")
	cmd.Dir, cmd.Env, cmd.ExtraFiles = dir, []string{}, []*os.File{child}
	err = cmd.Start()
	child.Close()
	if err != nil {
		return errOffline
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		cancel()
		close(exited)
	}()
	defer func() {
		cancel()
		<-exited
	}()
	if err := controller.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return errOffline
	}
	host, err := register(controller, port)
	if err != nil || session.Err() != nil {
		return errOffline
	}
	err = serve(session, host)
	if ctx.Err() == nil && session.Err() != nil {
		return errOffline
	}
	return err
}
