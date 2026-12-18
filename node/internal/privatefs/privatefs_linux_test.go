package privatefs

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// An access list whose mask grants nothing leaves the mode at 0700. The
// folder and the file are refused all the same.
func TestAccessListRefused(t *testing.T) {
	dir := folder(t)
	inner := filepath.Join(dir, "inner")
	file := filepath.Join(dir, "file")
	if os.Mkdir(inner, 0700) != nil || os.WriteFile(file, []byte("x"), 0600) != nil {
		t.Fatal("fixture")
	}
	list := binary.LittleEndian.AppendUint32(nil, 2)
	for _, e := range [][3]uint32{{0x01, 7, 0xffffffff}, {0x02, 7, 12345}, {0x04, 0, 0xffffffff}, {0x10, 0, 0xffffffff}, {0x20, 0, 0xffffffff}} {
		list = binary.LittleEndian.AppendUint16(list, uint16(e[0]))
		list = binary.LittleEndian.AppendUint16(list, uint16(e[1]))
		list = binary.LittleEndian.AppendUint32(list, e[2])
	}
	for _, path := range []string{inner, file} {
		if err := unix.Setxattr(path, "system.posix_acl_access", list, 0); errors.Is(err, unix.ENOTSUP) {
			t.Skip("this file system keeps no access lists")
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if info, err := os.Stat(inner); err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("fixture mode", info.Mode(), err)
	}
	if RuntimeDir(inner) {
		t.Fatal("took a folder with an access list")
	}
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if Empty(f) {
		t.Fatal("took a file with an access list")
	}
	if !RuntimeDir(dir) {
		t.Fatal("refused the clean parent")
	}
}
