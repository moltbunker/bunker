//go:build darwin && !cgo

package build

import (
	"os"
	"os/exec"
	"testing"

	"bunker.local/node/internal/build/vmimage"
)

const bootSpawnAvailable = false

func TestSpawnBootGuardRefusesWithoutCGO(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^TestBootChild$")
	cmd.Dir, cmd.Env = t.TempDir(), []string{}
	input, controller, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	defer controller.Close()
	response, output, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer response.Close()
	defer output.Close()
	if child, err := spawnBootGuard(cmd, input, output); child != nil || err != ErrEnvironment {
		t.Fatal("unisolated guard launch without cgo", err)
	}
}

func TestRunBootRefusesWithoutCGO(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^TestBootChild$")
	cmd.Dir, cmd.Env = t.TempDir(), []string{}
	console := vmimage.NewConsole()
	if result, err := runBoot(t.Context(), cmd, console, 8); result != nil || err != ErrEnvironment ||
		cmd.Process != nil || cmd.ProcessState != nil || console.Fresh() {
		t.Fatal("unisolated process launch without cgo", err)
	}
}
