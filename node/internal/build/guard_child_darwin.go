//go:build darwin && arm64 && cgo && builder_vm

package build

/*
#include <libproc.h>

static pid_t fixture_guard_child(pid_t parent) {
    pid_t children[2] = {0, 0};
    int count = proc_listchildpids(parent, children, sizeof(children));
    if (count != 1 || children[1] != 0) return -1;
    return children[0];
}
*/
import "C"

// Only the explicitly tagged HVF test calls this helper. Query the live
// guardian created by this controller, never a caller-supplied PID.
func fixtureGuardChild(g *bootGuard) int {
	if g == nil || g.child == nil || g.child.Pid <= 1 {
		return -1
	}
	select {
	case <-g.done:
		return -1
	default:
		return int(C.fixture_guard_child(C.pid_t(g.child.Pid)))
	}
}
