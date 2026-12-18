package profile

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

const accessList = "system.posix_acl_access"

// grantOthers adds an access list that the mode does not show: its mask
// grants nothing, so the permission bits stay as they were.
func grantOthers(t *testing.T, target string) {
	t.Helper()
	var st unix.Stat_t
	must(t, unix.Stat(target, &st))
	list := binary.LittleEndian.AppendUint32(nil, 2)
	for _, e := range [][3]uint32{{0x01, st.Mode >> 6 & 7, 0xffffffff}, {0x02, 7, 12345}, {0x04, 0, 0xffffffff}, {0x10, 0, 0xffffffff}, {0x20, 0, 0xffffffff}} {
		list = binary.LittleEndian.AppendUint16(list, uint16(e[0]))
		list = binary.LittleEndian.AppendUint16(list, uint16(e[1]))
		list = binary.LittleEndian.AppendUint32(list, e[2])
	}
	must(t, unix.Setxattr(target, accessList, list, 0))
	var after unix.Stat_t
	if unix.Stat(target, &after) != nil || after.Mode != st.Mode {
		t.Fatal("the access list changed the mode")
	}
}

func clearGrant(t *testing.T, target string) {
	t.Helper()
	must(t, unix.Removexattr(target, accessList))
}
