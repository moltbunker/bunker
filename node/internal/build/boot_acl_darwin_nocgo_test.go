//go:build darwin && !cgo

package build

import "testing"

const bootACLAvailable = false

func TestPrivateBootDirWithoutCGO(t *testing.T) {
	if err := checkPrivateBootDir(t.TempDir()); err != ErrEnvironment {
		t.Fatal("could not verify ACL but accepted directory")
	}
}
