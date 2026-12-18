//go:build darwin && arm64 && cgo

package api

/*
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/stat.h>
#include <unistd.h>

static int recovery_process(int pid, struct proc_bsdinfo *p) {
 return pid > 1 && geteuid() != 0 &&
   proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, p, sizeof(*p)) == sizeof(*p) &&
   p->pbi_pid == (uint32_t)pid && p->pbi_uid == geteuid() &&
   p->pbi_ruid == geteuid() && p->pbi_start_tvsec != 0;
}

// Look up only the authenticated process's descriptor 0. Check its
// character device, ownership, controlling terminal and foreground group.
static int recovery_input(int pid, uint64_t sec, uint64_t micros, uint32_t device, struct vnode_fdinfowithpath *v) {
 struct proc_bsdinfo p;
 if (!recovery_process(pid, &p) || p.pbi_start_tvsec != sec || p.pbi_start_tvusec != micros ||
    p.e_tdev != device || p.pbi_pgid <= 1 || p.e_tpgid != p.pbi_pgid ||
    proc_pidfdinfo(pid, STDIN_FILENO, PROC_PIDFDVNODEPATHINFO, v, sizeof(*v)) != sizeof(*v))
    return 0;
 struct vinfo_stat *s = &v->pvip.vip_vi.vi_stat;
 return S_ISCHR(s->vst_mode) && s->vst_uid == geteuid() && s->vst_rdev == device &&
   v->pvip.vip_path[sizeof(v->pvip.vip_path)-1] == 0;
}
*/
import "C"

import (
	"os"
	"regexp"

	"golang.org/x/sys/unix"
)

func captureRecoveryPeer(fd int) recoveryPeer {
	pid, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	var p C.struct_proc_bsdinfo
	if err != nil || C.recovery_process(C.int(pid), &p) == 0 {
		return recoveryPeer{}
	}
	return recoveryPeer{pid, uint64(p.pbi_start_tvsec), uint64(p.pbi_start_tvusec)}
}

var recoveryTerminalName = regexp.MustCompile(`^/dev/ttys[0-9]{3,5}$`)

func (p recoveryPeer) stdin(device uint32) (string, uint64, uint32) {
	var v C.struct_vnode_fdinfowithpath
	if device == 0 || device == ^uint32(0) || C.recovery_input(C.int(p.pid), C.uint64_t(p.started), C.uint64_t(p.micros), C.uint32_t(device), &v) == 0 {
		return "", 0, 0
	}
	path := C.GoString(&v.pvip.vip_path[0])
	if !recoveryTerminalName.MatchString(path) {
		return "", 0, 0
	}
	st := v.pvip.vip_vi.vi_stat
	return path, uint64(st.vst_ino), uint32(st.vst_dev)
}

func (p recoveryPeer) matches(term *os.File, device uint32) bool {
	path, ino, dev := p.stdin(device)
	var st unix.Stat_t
	return path != "" && path == term.Name() && unix.Fstat(int(term.Fd()), &st) == nil &&
		st.Mode&unix.S_IFMT == unix.S_IFCHR && st.Ino == ino && uint32(st.Dev) == dev &&
		uint32(st.Rdev) == device && st.Uid == uint32(os.Geteuid())
}

func (p recoveryPeer) open(device uint32) (*os.File, error) {
	path, _, _ := p.stdin(device)
	if path == "" {
		return nil, ErrLocal
	}
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW_ANY|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrLocal
	}
	term := os.NewFile(uintptr(fd), path)
	if _, err := unix.IoctlGetTermios(fd, unix.TIOCGETA); err != nil || !p.matches(term, device) || unix.SetNonblock(fd, false) != nil {
		term.Close()
		return nil, ErrLocal
	}
	return term, nil
}
