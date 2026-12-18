//go:build linux && (amd64 || arm64)

package runtime

import (
	goruntime "runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The filter applies on the locked launcher thread. execve replaces the
// process with that thread, and all later worker threads inherit the filter.
// Only little-endian 64-bit ABIs are supported.
func restrictSyscalls() bool {
	type ins = unix.SockFilter
	load := func(offset uint32) ins {
		return ins{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offset}
	}
	equal := func(value uint32, yes, no uint8) ins {
		return ins{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: value, Jt: yes, Jf: no}
	}
	mask := func(value uint32) ins {
		return ins{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: value}
	}
	ret := func(code uint32) ins { return ins{Code: unix.BPF_RET | unix.BPF_K, K: code} }
	allow, deny := ret(unix.SECCOMP_RET_ALLOW), ret(unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM))
	// Linux seccomp_data starts with syscall number, audit architecture,
	// instruction pointer and six uint64 arguments.
	const arg0, arg2 = 16, 32
	filter := []ins{load(4), equal(auditArch, 1, 0), ret(unix.SECCOMP_RET_KILL_PROCESS), load(0)}
	rule := func(number uint32, body ...ins) {
		filter = append(filter, equal(number, 0, uint8(len(body))))
		filter = append(filter, body...)
	}
	// Only read-only opens below the chroot. No ambient network, mount,
	// tracing, namespace, io_uring, BPF or descriptor-passing APIs.
	const writeFlags = unix.O_ACCMODE | unix.O_CREAT | unix.O_TRUNC | unix.O_APPEND | (unix.O_TMPFILE &^ unix.O_DIRECTORY)
	rule(unix.SYS_OPENAT, load(arg2), mask(writeFlags), equal(0, 0, 1), allow, deny)
	// Pulley interprets the guest. The kernel installs the native static ELF
	// at exec. No userspace mapping may request executable memory afterward.
	for _, nr := range []uint32{unix.SYS_MMAP, unix.SYS_MPROTECT} {
		rule(nr, load(arg2), mask(unix.PROT_EXEC), equal(0, 0, 1), allow, deny)
	}
	// Permit thread creation, never a separate process or a new namespace.
	const shared = unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SIGHAND | unix.CLONE_THREAD
	const optional = unix.CLONE_SYSVSEM | unix.CLONE_SETTLS | unix.CLONE_PARENT_SETTID |
		unix.CLONE_CHILD_CLEARTID | unix.CLONE_CHILD_SETTID | unix.CLONE_DETACHED
	rule(unix.SYS_CLONE, load(arg0), mask(^uint32(optional)), equal(shared, 0, 1), allow, deny)
	// The pointers in clone3 cannot be filtered by classic BPF. Ask libc
	// to fall back to the argument-checked clone above.
	rule(unix.SYS_CLONE3, ret(unix.SECCOMP_RET_ERRNO|uint32(unix.ENOSYS)))
	rule(unix.SYS_PRLIMIT64, load(arg2), equal(0, 1, 0), deny,
		load(arg2+4), equal(0, 0, 1), allow, deny)
	rule(unix.SYS_PRCTL, load(arg0),
		equal(unix.PR_GET_NO_NEW_PRIVS, 0, 1), allow,
		equal(unix.PR_GET_SECCOMP, 0, 1), allow,
		equal(unix.PR_GET_PDEATHSIG, 0, 1), allow,
		equal(unix.PR_GET_NAME, 0, 1), allow,
		equal(unix.PR_SET_NAME, 0, 1), allow, deny)
	for _, nr := range append([]uint32{
		unix.SYS_READ, unix.SYS_WRITE, unix.SYS_READV, unix.SYS_WRITEV, unix.SYS_PREAD64,
		unix.SYS_CLOSE, unix.SYS_FCNTL, unix.SYS_FSTAT, unix.SYS_NEWFSTATAT, unix.SYS_STATX,
		unix.SYS_LSEEK, unix.SYS_GETDENTS64, unix.SYS_READLINKAT, unix.SYS_FACCESSAT,
		unix.SYS_EXECVE, unix.SYS_BRK, unix.SYS_MUNMAP, unix.SYS_MREMAP, unix.SYS_MADVISE,
		unix.SYS_MINCORE, unix.SYS_FUTEX, unix.SYS_SET_ROBUST_LIST, unix.SYS_RSEQ,
		unix.SYS_SET_TID_ADDRESS, unix.SYS_SCHED_YIELD, unix.SYS_SCHED_GETAFFINITY,
		unix.SYS_GETRLIMIT, unix.SYS_NANOSLEEP, unix.SYS_CLOCK_NANOSLEEP,
		unix.SYS_CLOCK_GETTIME, unix.SYS_CLOCK_GETRES, unix.SYS_GETTIMEOFDAY, unix.SYS_GETRANDOM,
		unix.SYS_EPOLL_CREATE1, unix.SYS_EPOLL_CTL, unix.SYS_EPOLL_PWAIT,
		unix.SYS_EVENTFD2, unix.SYS_PIPE2, unix.SYS_PPOLL, unix.SYS_PSELECT6,
		unix.SYS_RT_SIGACTION, unix.SYS_RT_SIGPROCMASK, unix.SYS_RT_SIGRETURN,
		unix.SYS_RT_SIGPENDING, unix.SYS_RT_SIGTIMEDWAIT, unix.SYS_SIGALTSTACK,
		unix.SYS_TGKILL, unix.SYS_KILL, unix.SYS_EXIT, unix.SYS_EXIT_GROUP,
		unix.SYS_GETPID, unix.SYS_GETTID, unix.SYS_GETUID, unix.SYS_GETEUID,
		unix.SYS_GETPPID, unix.SYS_GETGID, unix.SYS_GETEGID, unix.SYS_GETGROUPS,
		unix.SYS_GETCWD, unix.SYS_UNAME, unix.SYS_SYSINFO, unix.SYS_GETRUSAGE,
		unix.SYS_TIMES, unix.SYS_RESTART_SYSCALL, unix.SYS_CAPGET, unix.SYS_GETCPU,
	}, archSyscalls...) {
		rule(nr, allow)
	}
	filter = append(filter, deny)
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&program)))
	goruntime.KeepAlive(filter)
	return errno == 0
}
