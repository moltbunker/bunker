//go:build darwin && cgo

package build

/*
#include <fcntl.h>
#include <errno.h>
#include <libproc.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#if __ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__ >= 260000
#define boot_chdir posix_spawn_file_actions_addchdir
#else
#define boot_chdir posix_spawn_file_actions_addchdir_np
#endif

static int boot_pipe(int fd, int mode) {
    struct stat st;
    if (fd <= STDERR_FILENO || fstat(fd, &st) || !S_ISFIFO(st.st_mode)) return 0;
    int flags = fcntl(fd, F_GETFL);
    return flags >= 0 && (flags & O_ACCMODE) == mode;
}

static int boot_stdin(posix_spawn_file_actions_t *actions, int input) {
    if (input == -1)
        return posix_spawn_file_actions_addopen(actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    return posix_spawn_file_actions_adddup2(actions, input, STDIN_FILENO) ||
           posix_spawn_file_actions_addclose(actions, input);
}

// Make the descriptor boundary atomic with exec. Even files inherited
// without FD_CLOEXEC by the controller must be absent in the VM process.
static pid_t spawn_boot(char *dir, char **args, char **env, int input, int output) {
    posix_spawnattr_t attrs;
    posix_spawn_file_actions_t actions;
    sigset_t empty;
    pid_t pid = -1;
    short flags = POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK;
    // A group alone could admit unrelated members of the login session.
    // Give the guardian a new session. Its foreground VM inherits both IDs.
    if (input != -1) flags |= POSIX_SPAWN_SETSID;
    if (input == output || !boot_pipe(output, O_WRONLY)) return -1;
    // Sharing a pipe in both directions would keep the lifetime writer
    // alive inside the guardian. Darwin assigns each end its own inode.
    if (input != -1) {
        struct pipe_fdinfo in, out;
        if (!boot_pipe(input, O_RDONLY) ||
            proc_pidfdinfo(getpid(), input, PROC_PIDFDPIPEINFO, &in, sizeof(in)) != sizeof(in) ||
            proc_pidfdinfo(getpid(), output, PROC_PIDFDPIPEINFO, &out, sizeof(out)) != sizeof(out) ||
            !in.pipeinfo.pipe_peerhandle || !out.pipeinfo.pipe_handle ||
            in.pipeinfo.pipe_peerhandle == out.pipeinfo.pipe_handle) return -1;
    }
    if (posix_spawnattr_init(&attrs)) return -1;
    if (posix_spawn_file_actions_init(&actions)) {
        posix_spawnattr_destroy(&attrs);
        return -1;
    }
    if (sigemptyset(&empty) ||
        posix_spawnattr_setsigmask(&attrs, &empty) ||
        posix_spawnattr_setflags(&attrs, flags) ||
        boot_chdir(&actions, dir) ||
        boot_stdin(&actions, input) ||
        posix_spawn_file_actions_adddup2(&actions, output, STDOUT_FILENO) ||
        posix_spawn_file_actions_addclose(&actions, output) ||
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) ||
        posix_spawn(&pid, args[0], &actions, &attrs, args, env)) {
        pid = -1;
    }
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attrs);
    return pid;
}

// Sole waiter, invoked only for our verified session leader. WNOWAIT keeps
// the leader waitable, so its PID cannot be reused until the following Wait.
// Return zero only when waitid confirms our child is still pending.
static int finish_boot_session(pid_t leader, int denied, int force) {
    if (leader <= 1 || leader == getpgrp()) return 1;
    siginfo_t info = {0};
    while (waitid(P_PID, (id_t)leader, &info, WEXITED | WSTOPPED | WNOWAIT | WNOHANG) == -1) {
        if (errno != EINTR) return 1;
    }
    if (info.si_pid != 0 && info.si_pid != leader) return 1;
    // Darwin can return a stop even when only WEXITED was requested.
    // It must never send the waiter into a blocking Wait on a live child.
    if (info.si_pid == 0 || info.si_code == CLD_STOPPED ||
            info.si_code == CLD_TRAPPED || info.si_code == CLD_CONTINUED) {
        // A stopped guardian cannot handle EOF. Escalate only once and
        // only to the direct child. Still require its terminal event below.
        if (force) (void)kill(leader, SIGKILL);
        return 0;
    }
    switch (info.si_code) {
        case CLD_EXITED:
            if (info.si_status == 0 || info.si_status == denied) return 1;
            break;
        case CLD_KILLED:
        case CLD_DUMPED:
            break;
        default:
            return 1;
    }
    // Best effort only. Even a successful signal cannot prove VM exit.
    (void)killpg(leader, SIGKILL);
    return 1;
}
*/
import "C"

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The VM never receives the guardian's lifetime channel or any other input.
func spawnBoot(cmd *exec.Cmd, output *os.File) (*os.Process, error) {
	return spawnBootProcess(cmd, nil, output)
}

func spawnBootGuard(cmd *exec.Cmd, input, output *os.File) (*os.Process, error) {
	if input == nil {
		return nil, ErrEnvironment
	}
	return spawnBootProcess(cmd, input, output)
}

func finishBootSession(leader *os.Process, force <-chan struct{}) {
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	var stop C.int
	for C.finish_boot_session(C.pid_t(leader.Pid), C.int(guardDenied), stop) == 0 {
		select {
		case <-force:
			force, stop = nil, 1
		case <-tick.C:
			stop = 0
		}
	}
}

// Keep the direct child and its PID under the supervisor's exclusive
// ownership. No shell, PATH lookup, process-wide chdir or FD sweep.
func spawnBootProcess(cmd *exec.Cmd, input, output *os.File) (*os.Process, error) {
	if cmd == nil || output == nil || cmd.Err != nil || len(cmd.Args) == 0 || cmd.Args[0] != cmd.Path ||
		!filepath.IsAbs(cmd.Path) || !filepath.IsAbs(cmd.Dir) || strings.IndexByte(cmd.Dir, 0) >= 0 || cmd.Env == nil ||
		cmd.Process != nil || cmd.ProcessState != nil || cmd.Cancel != nil || cmd.SysProcAttr != nil ||
		len(cmd.ExtraFiles) != 0 || cmd.Stdin != nil || cmd.Stdout != nil || cmd.Stderr != nil {
		return nil, ErrEnvironment
	}
	in := C.int(-1)
	if input != nil {
		in = C.int(input.Fd())
		// A closed descriptor must never select the null-input VM path.
		if in <= 2 {
			return nil, ErrEnvironment
		}
	}
	dir := C.CString(cmd.Dir)
	defer C.free(unsafe.Pointer(dir))
	args := make([]*C.char, len(cmd.Args)+1)
	env := make([]*C.char, len(cmd.Env)+1)
	for _, list := range []struct {
		strings []string
		vector  []*C.char
	}{{cmd.Args, args}, {cmd.Env, env}} {
		for i, s := range list.strings {
			if strings.IndexByte(s, 0) >= 0 {
				return nil, ErrEnvironment
			}
			list.vector[i] = C.CString(s)
			defer C.free(unsafe.Pointer(list.vector[i]))
		}
	}
	pid := int(C.spawn_boot(dir, &args[0], &env[0], in, C.int(output.Fd())))
	runtime.KeepAlive(input)
	runtime.KeepAlive(output)
	if pid <= 1 {
		return nil, ErrEnvironment
	}
	child, err := os.FindProcess(pid)
	if err != nil {
		// Still our unreaped child. Never abandon it on handle failure.
		_ = unix.Kill(pid, unix.SIGKILL)
		for {
			if waited, err := unix.Wait4(pid, nil, 0, nil); err != unix.EINTR {
				if err != nil || waited != pid {
					return nil, errBootWait
				}
				break
			}
		}
		return nil, ErrEnvironment
	}
	return child, nil
}
