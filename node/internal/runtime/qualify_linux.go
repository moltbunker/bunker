package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var (
	// ErrNamespaces means this Linux will not give the node program the
	// user namespace its worker launcher starts in.
	ErrNamespaces = fmt.Errorf("%w: this Linux does not let the node program create a user namespace", ErrIsolation)
	// ErrDelegation means the node was not started in a control group it
	// may divide, so no worker could be given hard limits.
	ErrDelegation = fmt.Errorf("%w: the node is not in a delegated control group", ErrIsolation)
)

const probeFlag = "--bunker-private-linux-probe"

// CheckNamespaces starts this program once the way the launcher starts,
// without a worker, and reports whether the system allowed it. Ubuntu 24.04
// and later refuse unless an AppArmor profile names the program.
func CheckNamespaces(ctx context.Context) error {
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 || gid == 0 || uid != os.Getuid() || gid != os.Getgid() {
		return ErrIsolation
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", probeFlag)
	cmd.Dir, cmd.Env = "/", []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:                 unix.CLONE_NEWUSER | unix.CLONE_NEWIPC | unix.CLONE_NEWPID | unix.CLONE_NEWUTS | unix.CLONE_NEWNET,
		Unshareflags:               unix.CLONE_NEWNS,
		Setsid:                     true,
		Pdeathsig:                  0,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: workerID, HostID: uid, Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: workerID, HostID: gid, Size: 1}},
		GidMappingsEnableSetgroups: false,
		AmbientCaps:                []uintptr{unix.CAP_SYS_CHROOT},
	}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrNamespaces
	}
	return nil
}

// The probe child. It does what the launcher needs a capability for and
// nothing else: it never loads a worker.
func probeNamespaces() {
	if len(os.Args) != 2 || len(os.Environ()) != 0 || os.Getpid() != 1 ||
		os.Getuid() != workerID || os.Getgid() != workerID ||
		unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != nil || unix.Chroot("/") != nil {
		os.Exit(126)
	}
	os.Exit(0)
}

// DelegationReady only reads the running service's control group. A diagnostic
// request must never enable controllers or change any other service's limits.
func DelegationReady() bool {
	fd, err := delegation()
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	return controllersEnabled(fd)
}

// CheckDelegation reports whether this process may give each worker its own
// limited control group. It holds only inside the node's own service.
func CheckDelegation() error {
	fd, err := delegation()
	if err != nil {
		return ErrDelegation
	}
	defer unix.Close(fd)
	if !enableControllers(fd) {
		return ErrDelegation
	}
	return nil
}

// AppArmorProfile is the whole change a restricted Linux needs: the named
// program, and only it, may create user namespaces. It stays otherwise as
// unconfined as before, and its workers lose every capability themselves.
func AppArmorProfile(program string) (string, error) {
	ok := filepath.IsAbs(program) && filepath.Clean(program) == program && len(program) <= 512
	for _, r := range program {
		ok = ok && (r == '/' || r == '.' || r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
	}
	if !ok || strings.Contains(program, "..") {
		return "", errors.New("the node program's path must be absolute and plain")
	}
	return "abi <abi/4.0>,\ninclude <tunables/global>\n\n" +
		"# Lets the Bunker node, and nothing else, create the user namespace that\n" +
		"# isolates each agent's worker. The worker drops every capability.\n" +
		"profile bunkerd " + program + " flags=(unconfined) {\n  userns,\n}\n", nil
}
