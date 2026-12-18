package build

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/monitor"
	"golang.org/x/sys/unix"
)

const (
	bootWorkspace = "bunker-builder"
	guardMode     = "--bunker-private-hvf-guardian"
	guardReady    = 0x52
	guardStart    = 0x53
	guardDenied   = 126
	guardUnknown  = 125
	guardGrace    = 3 * time.Second
)

var bootFiles = [...]string{"kernel", "boot.cpio", hvfExecutable}

var errBootWait = errors.New("builder child exit unconfirmed")

// The guardian owns the VM, its deadline and its staging files. The
// controller owns the lifetime writer and waits for the private session
// leader. It never looks up a VM PID or signals a reaped leader.
type bootGuard struct {
	root            *os.Root
	child           *os.Process
	life, response  *os.File
	console         *vmimage.Console
	limit           uint32
	until           time.Duration
	done            chan struct{}
	force           chan struct{} // request escalation from the sole waiter
	success         bool          // written by the sole waiter before closing done
	uncertain       bool          // exit did not establish the fate of a started VM
	transferred     bool          // controller sent the start byte
	armed           bool          // READY received, staging permitted
	started, closed bool          // controller use is sequential
}

func guardStageName(base string) bool {
	name, ok := strings.CutPrefix(base, "bunker-hvf-")
	return ok && len(name) > 0 && len(name) <= 10 && strings.Trim(name, "0123456789") == ""
}

func guardDirectory(dir string) bool {
	if !guardStageName(filepath.Base(dir)) || checkPrivateBootDir(dir) != nil {
		return false
	}
	f, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer f.Close()
	_, err = f.Readdirnames(1)
	return err == io.EOF
}

func removeBootDir(dir string, original os.FileInfo) bool {
	current, err := os.Lstat(dir)
	return err == nil && os.SameFile(original, current) && unix.Rmdir(dir) == nil
}

func guardTime(until time.Duration) bool {
	now, ok := monitor.ContinuousTime()
	return ok && until > now && until-now <= maxBootTime
}

func privateGuardSession(pid int) bool {
	if pid <= 1 {
		return false
	}
	sid, err := unix.Getsid(pid)
	if err != nil || sid != pid {
		return false
	}
	group, err := unix.Getpgid(pid)
	return err == nil && group == pid
}

func startBootGuard(ctx context.Context, dir string, console *vmimage.Console, outputLimit uint32, revision [32]byte) (*bootGuard, error) {
	return startProfileGuard(ctx, dir, console, outputLimit, revision, baseProfile)
}

func startProfileGuard(ctx context.Context, dir string, console *vmimage.Console, outputLimit uint32, revision [32]byte, profile bootProfile) (*bootGuard, error) {
	// The caller passes only its own freshly created private directory.
	// On failure before READY it is still empty. Never recursively remove
	// a pre-existing, renamed or recycled path.
	original, err := os.Lstat(dir)
	if err != nil || original.Mode() != os.ModeDir|0700 || !strings.HasPrefix(filepath.Base(dir), "bunker-hvf-") {
		return nil, ErrEnvironment
	}
	handedOff := false
	defer func() {
		if !handedOff {
			removeBootDir(dir, original)
		}
	}()
	if !guardDirectory(dir) {
		return nil, ErrEnvironment
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, ErrEnvironment
	}
	var child *os.Process
	defer func() {
		if child == nil {
			_ = root.Close()
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if revision == [32]byte{} {
		return nil, ErrEnvironment
	}
	if outputLimit == 0 || outputLimit > 2<<20 || !console.Fresh() {
		return nil, vmimage.ErrOutput
	}
	self, err := os.Executable()
	if err != nil || !filepath.IsAbs(self) {
		return nil, ErrEnvironment
	}
	input, life, err := os.Pipe()
	if err != nil {
		return nil, ErrEnvironment
	}
	defer input.Close()
	response, output, err := os.Pipe()
	if err != nil {
		_ = life.Close()
		return nil, ErrEnvironment
	}
	defer func() {
		if child == nil {
			_ = output.Close()
			_ = response.Close()
			_ = life.Close()
		}
	}()
	now, ok := monitor.ContinuousTime()
	budget := maxBootTime
	if deadline, exists := ctx.Deadline(); exists {
		budget = min(budget, time.Until(deadline))
	}
	if !ok || budget <= 0 || response.SetReadDeadline(time.Now().Add(min(budget, guardGrace))) != nil {
		return nil, ErrEnvironment
	}
	until := now + budget
	cmd := exec.Command(self, guardMode, strconv.Itoa(os.Getpid()), strconv.FormatInt(int64(until), 10), console.Challenge(), hex.EncodeToString(revision[:]))
	if profile != baseProfile {
		cmd.Args = append(cmd.Args, string(profile))
	}
	cmd.Dir, cmd.Env = dir, []string{}
	child, err = spawnBootGuard(cmd, input, output)
	if err != nil {
		return nil, ErrEnvironment
	}
	g := &bootGuard{
		root: root, child: child, life: life, response: response, console: console,
		limit: outputLimit, until: until, done: make(chan struct{}), force: make(chan struct{}),
	}
	isolated := privateGuardSession(child.Pid)
	go func() {
		if isolated {
			// This is the only waiter. If the guardian died unexpectedly,
			// stop any surviving VM before releasing the leader's identity.
			finishBootSession(g.child, g.force)
		}
		status, err := g.child.Wait()
		g.success = err == nil && status != nil && status.Success()
		g.uncertain = !g.success && (err != nil || status == nil || status.ExitCode() != guardDenied)
		close(g.done)
	}()
	// Do not retain our own output writer while awaiting READY.
	if output.Close() != nil || !isolated {
		g.abort()
		return nil, ErrEnvironment
	}
	var ack [1]byte
	stop := context.AfterFunc(ctx, func() { _ = response.SetReadDeadline(time.Now()) })
	_, err = io.ReadFull(response, ack[:])
	if !stop() || err != nil || ack[0] != guardReady || response.SetReadDeadline(time.Time{}) != nil || !guardTime(until) {
		g.abort()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrEnvironment
	}
	handedOff = true
	g.armed = true
	return g, nil
}

// Closing the writer wakes the guardian even when VM output is blocked.
// Allow two seconds for cooperative shutdown. Leave one second of the same
// grace period for the sole waiter to stop a stalled guardian and its VM.
func (g *bootGuard) abort() {
	if g.closed {
		return
	}
	g.closed = true
	_ = g.life.Close()
	_ = g.response.Close()
	defer g.root.Close()
	deadline := time.NewTimer(guardGrace)
	defer deadline.Stop()
	cooperative := time.NewTimer(guardGrace - time.Second)
	defer cooperative.Stop()
	select {
	case <-g.done:
	case <-cooperative.C:
		close(g.force)
		select {
		case <-g.done:
		case <-deadline.C:
			return
		}
	}
	if !g.success && g.armed {
		// A suspend-aware expiry can race creation of the next staged
		// file. Retry only after the guardian and the writer have stopped.
		// Keep the original open directory pinned across both operations.
		for _, name := range bootFiles {
			if st, err := g.root.Lstat(name); err == nil && !st.IsDir() {
				_ = g.root.Remove(name)
			}
		}
		if original, err := g.root.Stat("."); err == nil {
			removeBootDir(g.root.Name(), original)
		}
	}
}

func (g *bootGuard) run(ctx context.Context) (*vmimage.Result, error) {
	if g.closed || g.started {
		return nil, ErrConsumed
	}
	g.started = true
	defer g.abort()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return collectBoot(ctx, g.console, g.limit, g.supervise)
}

func (g *bootGuard) supervise(ctx context.Context, out *bootOutput) error {
	if !guardTime(g.until) || ctx.Err() != nil {
		return ErrEnvironment
	}
	n, err := g.life.Write([]byte{guardStart})
	g.transferred = n > 0
	if err != nil || n != 1 {
		return ErrEnvironment
	}
	copied := make(chan error, 1)
	go func() {
		_, err := io.Copy(out, g.response)
		if err != nil {
			out.stop()
		}
		copied <- err
	}()
	select {
	case <-g.done:
	case <-ctx.Done():
		g.abort()
		<-copied
		return ErrEnvironment
	}
	if err := joinBootOutput(ctx, g.response, copied); err != nil || !g.success || !guardTime(g.until) {
		return ErrEnvironment
	}
	return nil
}

// The handoff has exactly one start byte. EOF, extra bytes, a dead
// controller (even with a leaked writer) or deadline expiry revoke it.
type guardWatch struct {
	parent int
	until  time.Duration
}

func (w guardWatch) poll(wait int) (bool, bool) {
	if os.Getppid() != w.parent || !guardTime(w.until) {
		return false, false
	}
	poll := []unix.PollFd{{Fd: 0, Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(poll, wait)
		if err == unix.EINTR {
			if !guardTime(w.until) {
				return false, false
			}
			continue
		}
		if err != nil || n < 0 || n > 1 || (n == 1 && poll[0].Revents != unix.POLLIN) {
			return false, false
		}
		return n == 1, true
	}
}

func (w guardWatch) live() bool {
	ready, ok := w.poll(0)
	return ok && !ready
}

func (w guardWatch) awaitStart() bool {
	for {
		ready, ok := w.poll(25)
		if !ok {
			return false
		}
		if ready {
			var b [1]byte
			n, err := unix.Read(0, b[:])
			return err == nil && n == 1 && b[0] == guardStart && w.live()
		}
	}
}

func guardCleanup(dir string) bool {
	// Only touch the original working directory and the three fixed names.
	// Never follow a replaced path into a different directory.
	original, err := os.Stat(".")
	if err != nil {
		return false
	}
	ok := true
	for _, name := range bootFiles {
		if err := unix.Unlink(name); err != nil && err != unix.ENOENT {
			ok = false
		}
	}
	return removeBootDir(dir, original) && ok
}

func stagedBootFiles(profile bootProfile) bool {
	limit := int64(maxHVFBase + maxHVFPayload)
	if profile == compactProfile {
		limit = vmimage.CompactImageLimit + (128 << 10)
	} else if profile == toolProfile {
		limit += vmimage.MaxToolArchive
	}
	for _, check := range []struct {
		name  string
		mode  os.FileMode
		limit int64
	}{
		{"kernel", 0400, maxHVFKernel}, {"boot.cpio", 0400, limit}, {hvfExecutable, 0500, maxHVFHost},
	} {
		info, err := os.Lstat(check.name)
		if err != nil || info.Mode() != check.mode || info.Size() <= 0 || info.Size() > check.limit {
			return false
		}
		var st unix.Stat_t
		if unix.Lstat(check.name, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
			return false
		}
	}
	return true
}

// The guardian constructs a fixed command. Only exact lowercase, nonzero
// digests may cross the command-line boundary.
func guardDigest(s string) ([32]byte, bool) {
	var out [32]byte
	if len(s) != 64 {
		return out, false
	}
	_, err := hex.Decode(out[:], []byte(s))
	if err != nil || out == [32]byte{} || hex.EncodeToString(out[:]) != s {
		return [32]byte{}, false
	}
	return out, true
}

// Only the offline qualification executable dispatches this helper.
// It accepts no command, output path, VM parameters or credentials.
func bootGuardMain() (code int) {
	profile := baseProfile
	if len(os.Args) == 7 {
		profile = bootProfile(os.Args[6])
		if profile != toolProfile && profile != compactProfile {
			return guardDenied
		}
	}
	if (len(os.Args) != 6 && len(os.Args) != 7) || os.Args[1] != guardMode || len(os.Environ()) != 0 ||
		!privateGuardSession(os.Getpid()) {
		return guardDenied
	}
	parent, err := strconv.Atoi(os.Args[2])
	if err != nil || parent <= 1 {
		return guardDenied
	}
	deadline, err := strconv.ParseInt(os.Args[3], 10, 64)
	challenge := os.Args[4]
	revision, valid := guardDigest(os.Args[5])
	_, fresh := guardDigest(challenge)
	if err != nil || deadline <= 0 || !valid || !fresh {
		return guardDenied
	}
	dir, err := os.Getwd()
	if err != nil || !guardDirectory(dir) || filepath.Base(filepath.Dir(dir)) != bootWorkspace {
		return guardDenied
	}
	// Serialize cooperating profiles on the operator's shared workspace.
	// Keep the lock in the guardian through VM reaping and file cleanup.
	root := filepath.Dir(dir)
	slot, err := claimBootSlot(root)
	if err != nil {
		return guardDenied
	}
	var flight bootFlight
	fd := int(slot.Fd())
	defer func() {
		clean := flight.finish(fd, dir, guardCleanup(dir))
		if (slot.Close() != nil || !clean) && code == 0 {
			code = guardDenied
		}
	}()
	w := guardWatch{parent, time.Duration(deadline)}
	if !w.live() {
		return guardDenied
	}
	if n, err := unix.Write(1, []byte{guardReady}); err != nil || n != 1 {
		return guardDenied
	}
	if !w.awaitStart() || !stagedBootFiles(profile) || !w.live() {
		return guardDenied
	}
	outFD, err := unix.FcntlInt(1, unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return guardDenied
	}
	output := os.NewFile(uintptr(outFD), "boot-console")
	flight.marker, flight.record, err = armBootFlight(fd, dir, bootSessionStamp())
	here, cwdErr := os.Stat(".")
	current, pathErr := os.Lstat(dir)
	if err != nil || cwdErr != nil || pathErr != nil || !os.SameFile(here, current) || !w.live() {
		flight.confirmed = true // no spawn was attempted
		_ = output.Close()
		return guardDenied
	}
	code = guardUnknown
	child, err := spawnBoot(hvfProcess(dir, challenge, revision, profile), output)
	closeErr := output.Close()
	if errors.Is(err, errBootWait) {
		return guardUnknown
	}
	if err != nil {
		// Spawn failed before creating a VM or after a confirmed wait.
		flight.confirmed = true
		return guardDenied
	}
	aborted := closeErr != nil || bootExitWhile(context.Background(), child.Pid, w.live) != nil
	if aborted {
		_ = child.Kill()
	}
	status, err := child.Wait()
	if err != nil || status == nil {
		return guardUnknown
	}
	flight.confirmed = true
	if aborted || !status.Success() || !w.live() {
		return guardDenied
	}
	return 0
}
