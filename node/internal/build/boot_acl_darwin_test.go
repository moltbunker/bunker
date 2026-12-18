//go:build darwin && cgo

package build

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const bootACLAvailable = true

func TestPrivateBootDir(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "boot")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivateBootDir(dir); err != nil {
		t.Fatal("private directory rejected", err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"", "/", "relative", dir + "/", root + "/./boot", dir + "\x00",
		file, alias, filepath.Join(alias, "boot"), filepath.Join(root, "absent")} {
		if err := checkPrivateBootDir(invalid); err != ErrEnvironment {
			t.Fatal("invalid boot path accepted", err)
		}
	}
	for _, mode := range []os.FileMode{0755, 0710, 0701, 0777, 0500, os.ModeSticky | 0700} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if err := checkPrivateBootDir(dir); err != ErrEnvironment {
			t.Fatalf("mode %o accepted", mode)
		}
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0770); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivateBootDir(dir); err != ErrEnvironment {
		t.Fatal("writable ancestor accepted")
	}
}

func TestPrivateBootDirACL(t *testing.T) {
	for _, tc := range []struct {
		name, rule string
		parent     bool
	}{
		{"leaf", "everyone allow list", false},
		{"inheritable", "everyone allow read,file_inherit,directory_inherit", false},
		{"ancestor", "everyone allow delete_child", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(root, "boot")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := checkPrivateBootDir(dir); err != nil {
				t.Fatal("unexpected baseline ACL", err)
			}
			target := dir
			if tc.parent {
				target = root
			}
			// Only the disposable test fixture invokes the native ACL utility.
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/bin/chmod", "+a", tc.rule, target)
			cmd.Env = []string{"LC_ALL=C"}
			if err := cmd.Run(); err != nil {
				t.Fatal("could not install disposable ACL", err)
			}
			if info, err := os.Lstat(target); err != nil || info.Mode() != os.ModeDir|0700 {
				t.Fatal("fixture changed permission bits")
			}
			if err := checkPrivateBootDir(dir); err != ErrEnvironment {
				t.Fatal("extended access accepted", err)
			}
		})
	}
}
