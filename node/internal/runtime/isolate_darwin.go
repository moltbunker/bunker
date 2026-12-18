//go:build cgo

package runtime

/*
#include <spawn.h>
#include <stdlib.h>

// Replace the trusted launcher in place so the supervisor still waits on
// the same PID. Close even non-CLOEXEC descriptors from the original daemon.
// With compiled set, the worker also keeps descriptor 3, a read-only file.
static void restricted_exec(char *parameter, char *profile, char *path, int compiled) {
    posix_spawnattr_t attrs;
    posix_spawn_file_actions_t actions;
    if (posix_spawnattr_init(&attrs) ||
        posix_spawnattr_setflags(&attrs, POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETEXEC) ||
        posix_spawn_file_actions_init(&actions)) return;
    for (int i = 0; i < 3; i++)
        if (posix_spawn_file_actions_addinherit_np(&actions, i)) return;
    if (compiled && posix_spawn_file_actions_addinherit_np(&actions, 3)) return;
    char *args[] = {"/usr/bin/sandbox-exec", "-D", parameter, "-p", profile, path, "--stdio", NULL};
    char *env[] = {NULL};
    posix_spawn(NULL, args[0], &actions, &attrs, args, env);
}
*/
import "C"

import (
	"bytes"
	"context"
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

//go:embed worker.sb
var developmentProfile string

const launcherFlag = "--bunker-private-darwin-launcher"

func MaybeEnterLauncher() {
	if len(os.Args) < 2 || os.Args[1] != launcherFlag {
		return
	}
	compiled := len(os.Args) == 4 && os.Args[3] == compiledFlag
	prepare := len(os.Args) == 4 && os.Args[3] == prepareFlag
	if (len(os.Args) == 3 || compiled || prepare) && len(os.Environ()) == 0 && filepath.IsAbs(os.Args[2]) && filepath.Clean(os.Args[2]) == os.Args[2] && filepath.Base(os.Args[2]) == "worker" {
		for kind, cap := range map[int]uint64{
			syscall.RLIMIT_CORE: 0, syscall.RLIMIT_FSIZE: 0,
			syscall.RLIMIT_CPU: 40, syscall.RLIMIT_NOFILE: 64,
		} {
			// Compiling a large program once takes longer than any request.
			if prepare && kind == syscall.RLIMIT_CPU {
				cap = prepareCPUSeconds
			}
			if syscall.Setrlimit(kind, &syscall.Rlimit{Cur: cap, Max: cap}) != nil {
				os.Exit(126)
			}
		}
		image := os.Args[2]
		// The operation either replaces this process or terminates it.
		inherit := C.int(0)
		if compiled {
			inherit = 1
		}
		C.restricted_exec(C.CString("WORKER="+image), C.CString(developmentProfile), C.CString(image), inherit)
	}
	os.Exit(126)
}
func validLauncherFiles(cmd *exec.Cmd, compiled bool) bool {
	if compiled {
		return len(cmd.ExtraFiles) == 1 && cmd.ExtraFiles[0] != nil
	}
	return len(cmd.ExtraFiles) == 0
}

// Check the private snapshot only after the supervisor has verified its
// independently provisioned SHA-256. A development signature authenticates no
// developer. Reject missing runtime protections and all entitlement grants.
func hardened(ctx context.Context, image string) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	check := func(args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "/usr/bin/codesign", append(args, image)...)
		cmd.Env = []string{"LC_ALL=C"}
		cmd.Dir = "/"
		return cmd
	}
	if check("--verify", "--strict").Run() != nil {
		return false
	}
	output, err := check("--display", "--verbose=2").CombinedOutput()
	if err != nil {
		return false
	}
	valid := false
	for line := range bytes.Lines(output) {
		if !bytes.HasPrefix(line, []byte("CodeDirectory ")) {
			continue
		}
		for _, field := range bytes.Fields(line) {
			if bytes.Equal(field, []byte("flags=0x10002(adhoc,runtime)")) ||
				bytes.Equal(field, []byte("flags=0x10000(runtime)")) {
				valid = true
			}
		}
	}
	if !valid {
		return false
	}
	entitlements, err := check("--display", "--entitlements", "-").Output()
	return err == nil && len(entitlements) == 0
}

// This OS profile is exercised by local fixtures only. A packaged hardened
// worker must pass the separate isolation checks before production admission.
func isolatedCommand(ctx context.Context, dir string, mode string) (*exec.Cmd, error) {
	const tool = "/usr/bin/sandbox-exec"
	info, err := os.Lstat(tool)
	if err != nil || !trusted(info, false) || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, ErrIsolation
	}
	image := filepath.Join(dir, "worker")
	if !hardened(ctx, image) {
		return nil, ErrIsolation
	}
	self, err := os.Executable()
	if err != nil || !filepath.IsAbs(self) {
		return nil, ErrIsolation
	}
	cmd := exec.CommandContext(ctx, self, launcherFlag, image)
	if mode != "" {
		cmd.Args = append(cmd.Args, mode)
	}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd, nil
}
