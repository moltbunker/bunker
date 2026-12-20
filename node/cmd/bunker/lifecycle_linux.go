package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/profile"
	pb "bunker.local/node/internal/rpc/controlv1"
)

// Set at link time to the SHA-256 of bunkerd in this installation.
var linuxDaemonPin string

var (
	errLinuxTool    = errors.New("the installed program is missing or changed. Reinstall the matching Linux tools together")
	errLinuxProfile = errors.New("this folder is unsafe or belongs to a separately managed node. Use its service manager or choose a new private folder with --node")
	errLinuxBusy    = errors.New("a node operation is in progress. Try again in a moment")
)

// Execute the returned open file through /proc/self/fd. A rename between
// verification and exec must not substitute a different program.
func linuxPinnedTool(ctx context.Context, name, pin string) (*os.File, error) {
	exe, err := os.Executable()
	if err != nil || filepath.Base(name) != name {
		return nil, errLinuxTool
	}
	return linuxOpenPinned(ctx, filepath.Join(filepath.Dir(exe), name), pin)
}

func linuxOpenPinned(ctx context.Context, path, pin string) (*os.File, error) {
	var expected [32]byte
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !decodePin(pin, &expected) {
		return nil, errLinuxTool
	}
	f, err := privatefs.OpenFile(path)
	if err != nil {
		return nil, errLinuxTool
	}
	var st unix.Stat_t
	const limit = 256 << 20
	_, caps := unix.Fgetxattr(int(f.Fd()), "security.capability", nil)
	if unix.Fstat(int(f.Fd()), &st) == nil && st.Mode == unix.S_IFREG|0500 && st.Nlink == 1 &&
		st.Uid == uint32(os.Geteuid()) && st.Size > 0 && st.Size <= limit && privatefs.Empty(f) &&
		(errors.Is(caps, unix.ENODATA) || errors.Is(caps, unix.ENOTSUP)) {
		sum := sha256.New()
		if n, err := io.Copy(sum, io.LimitReader(f, limit+1)); err == nil && n == st.Size &&
			[32]byte(sum.Sum(nil)) == expected && ctx.Err() == nil {
			return f, nil
		}
	}
	_ = f.Close()
	return nil, errLinuxTool
}

func linuxSetupCommand(p *product) *cobra.Command {
	var vault string
	cmd := &cobra.Command{Use: "setup", GroupID: groupComputer, Args: noArgs,
		Short:   "Set up your owner keys and start a local node",
		Long:    "Choose a passphrase in the terminal or unlock your existing owner keys. Starts a private node for this account. Run bunker doctor to check whether Linux can isolate agents.",
		Example: "bunker setup\tGet this computer ready",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return p.linuxLifecycle(cmd, "setup", false, vault)
		}}
	cmd.Flags().StringVar(&vault, "vault", linuxDefaultVault(), "File for your encrypted owner keys")
	return cmd
}

func linuxDaemonCommand(p *product) *cobra.Command {
	root := &cobra.Command{Use: "daemon", GroupID: groupComputer, Args: noArgs,
		Short:   "Manage your local Linux node",
		Long:    "Starts a background node for this account in an empty private folder. Use --node with an absolute path to select another folder. Separately managed nodes support status only.",
		Example: "bunker daemon start\tStart your node\nbunker daemon status\tCheck whether it is running",
		RunE:    func(cmd *cobra.Command, _ []string) error { return cmd.Help() }}
	for _, action := range []struct{ name, description string }{
		{"start", "Start the node and resume its agents"},
		{"status", "Check the node without starting it"},
		{"stop", "Shut down the node and its local clones"},
		{"restart", "Shut down the node and start it again"},
	} {
		var trace bool
		cmd := &cobra.Command{Use: action.name, Short: action.description, Args: noArgs,
			Example: "bunker daemon " + action.name + "\t" + action.description,
			RunE: func(cmd *cobra.Command, _ []string) error {
				return p.linuxLifecycle(cmd, action.name, trace, "")
			}}
		if action.name == "start" || action.name == "restart" {
			cmd.Flags().BoolVar(&trace, "trace", false, "Record every step for bunker doctor --export")
		}
		root.AddCommand(cmd)
	}
	return root
}

func (p *product) linuxLifecycle(cmd *cobra.Command, action string, trace bool, vault string) error {
	c := p.control()
	if !filepath.IsAbs(c.dir) || c.dir != filepath.Clean(c.dir) || c.dir == "/" ||
		(cmd.Flags().Changed("node") && p.dir == "") {
		return errLinuxProfile
	}
	ctx := cmd.Context()
	report := func(state string, owner []byte) error {
		if p.json {
			v := map[string]string{"daemon": state}
			if owner != nil {
				v["owner"] = hex.EncodeToString(owner)
			}
			return p.emit(cmd, v)
		}
		w := cmd.OutOrStdout()
		if owner != nil {
			fmt.Fprintln(w, "Your encrypted owner keys are ready. Run bunker doctor to check Linux isolation.")
		}
		_, err := fmt.Fprintf(w, "The Bunker node is %s.\n", state)
		return err
	}
	if action == "status" {
		state, err := linuxNodeStatus(ctx, c)
		if err != nil {
			return err
		}
		return report(state, nil)
	}
	if os.Geteuid() == 0 || os.Getegid() == 0 || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return errors.New("run this command as an unprivileged user, without sudo")
	}
	var daemon *os.File
	var err error
	if action != "stop" {
		// Check the replacement before asking a healthy daemon to stop.
		daemon, err = linuxPinnedTool(ctx, "bunkerd", linuxDaemonPin)
		if err != nil {
			return err
		}
		defer daemon.Close()
	}
	lease, running, err := linuxNodeLease(c.dir, daemon != nil)
	if err != nil {
		return err
	}
	if lease == nil {
		return report("off", nil)
	}
	defer lease.Close()
	var owner []byte
	if action == "setup" {
		owner, err = linuxInitializeOwner(cmd, vault)
		if err != nil {
			return err
		}
	}
	if running {
		if action == "start" || action == "setup" {
			check, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if !nodeAnswers(check, c) {
				return errLinuxBusy
			}
			return report("on", owner)
		}
		if err := linuxStopNode(ctx, c, lease); err != nil {
			return err
		}
	}
	if action == "stop" {
		return report("off", nil)
	}
	if err := linuxLaunchNode(ctx, c, lease, daemon, trace); err != nil {
		return err
	}
	return report("on", owner)
}

func linuxNodeStatus(ctx context.Context, c agentControl) (string, error) {
	// In particular, do not contend for an operator's profile lock when
	// checking status at the same time as their service starts.
	if _, err := os.Lstat(c.dir); errors.Is(err, os.ErrNotExist) {
		return "off", nil
	}
	if !privatefs.RuntimeDir(c.dir) {
		return "", errLinuxProfile
	}
	if api.ControlSocketAbsent(c.dir) {
		return "off", nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if nodeAnswers(ctx, c) {
		return "on", nil
	}
	return "", errors.New("the node did not confirm its status. Check the profile and daemon version")
}

// The profile lock belongs to bunkerd. The CLI only claims an empty folder
// and keeps a separate marker. A POSIX lock serializes lifecycle commands.
// The daemon inherits the flock on the same descriptor until process exit.
// A service running in a former CLI profile cannot be stopped through here.
const linuxMarker = ".bunker-cli-v1"

func linuxNodeLease(dir string, create bool) (*os.File, bool, error) {
	open := profile.OpenExisting
	if create {
		open = profile.Open
	}
	p, err := open(dir)
	running := errors.Is(err, profile.ErrLocked)
	if err == nil {
		defer p.Close()
	} else if !create && errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	} else if !running {
		return nil, false, errLinuxProfile
	}
	if !privatefs.RuntimeDir(dir) || !linuxNoSettings(dir) || (!running && api.Reachable(dir)) {
		return nil, false, errLinuxProfile
	}
	path := filepath.Join(dir, linuxMarker)
	const flags = os.O_RDWR | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY
	f, err := os.OpenFile(path, flags, 0)
	if errors.Is(err, os.ErrNotExist) && !running {
		d, openErr := os.Open(dir)
		if openErr != nil {
			return nil, false, errLinuxProfile
		}
		defer d.Close()
		if _, err := d.Readdirnames(1); err != io.EOF {
			return nil, false, errLinuxProfile
		}
		if !create {
			return nil, false, nil
		}
		f, err = os.OpenFile(path, flags|os.O_CREATE|os.O_EXCL, 0600)
	}
	if err != nil {
		return nil, false, errLinuxProfile
	}
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 ||
		st.Uid != uint32(os.Geteuid()) || st.Size != 0 || !privatefs.Empty(f) {
		_ = f.Close()
		return nil, false, errLinuxProfile
	}
	if unix.FcntlFlock(f.Fd(), unix.F_SETLK, &unix.Flock_t{Type: unix.F_WRLCK}) != nil {
		_ = f.Close()
		return nil, false, errLinuxBusy
	}
	err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if running && errors.Is(err, unix.EWOULDBLOCK) || !running && err == nil {
		return f, running, nil
	}
	_ = f.Close()
	return nil, false, errLinuxProfile
}

func linuxNoSettings(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, "node.toml"))
	return errors.Is(err, os.ErrNotExist)
}

func linuxStopNode(ctx context.Context, c agentControl, lease *os.File) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := c.call(ctx, func(ctx context.Context, client *api.Client) error {
		_, err := client.Stop(ctx, &pb.StopRequest{Header: client.Header("")})
		return err
	}); err != nil {
		return err
	}
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		err := unix.Flock(int(lease.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return errLinuxProfile
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func linuxLaunchNode(ctx context.Context, c agentControl, lease, daemon *os.File, trace bool) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	// Recheck after a passphrase prompt or graceful shutdown.
	p, err := profile.OpenExisting(c.dir)
	if err != nil || p.Close() != nil || !linuxNoSettings(c.dir) || api.Reachable(c.dir) {
		return errLinuxProfile
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cmd := exec.Command("/proc/self/fd/3", "run", "--profile", c.dir, "--agents")
	if trace {
		cmd.Args = append(cmd.Args, "--trace")
	}
	cmd.Dir, cmd.Env = "/", []string{}
	cmd.ExtraFiles = []*os.File{daemon, lease}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if cmd.Start() != nil {
		return errLinuxTool
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			// Only signal the child this invocation started.
			_ = cmd.Process.Signal(syscall.SIGTERM)
			return ctx.Err()
		case <-exited:
			return errors.New("the Bunker node stopped before it was ready. Check the profile and installation")
		case <-tick.C:
			if nodeAnswers(ctx, c) {
				return nil
			}
		}
	}
}
