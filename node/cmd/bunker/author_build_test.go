//go:build darwin || linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"bunker.local/node/internal/buildinfo"
	"golang.org/x/sys/unix"
)

// Missing source files are intentional. A valid set of flags reaches local
// file validation (errInput), while rejected flags must stop at errBuildPins.
func buildArgs(command, dir string) []string {
	args := []string{command, "../../../paper-index.yaml"}
	if command != "author-build" {
		args = append(args, filepath.Join(dir, privateMarker+".hex"),
			"--agent", strings.Repeat("a1", 32), "--author", strings.Repeat("a2", 32))
	}
	if command == "verify-build" {
		args = append(args, "--head", strings.Repeat("a3", 32), "--review", strings.Repeat("a4", 32))
	}
	return append(args, "--public-source", "--template-root", dir, "--cache", dir,
		"--index", filepath.Join(dir, privateMarker+"-index.rs"), "--lib", filepath.Join(dir, privateMarker+"-lib.rs"),
		"--owner", strings.Repeat("b1", 32), "--audience", strings.Repeat("b2", 32), "--builder", strings.Repeat("b3", 32),
		"--image", strings.Repeat("c1", 32), "--toolchain", strings.Repeat("c2", 32),
		"--packer", strings.Repeat("c3", 32), "--harness", strings.Repeat("c4", 32))
}

func buildFailure(t *testing.T, want error, args []string) {
	t.Helper()
	root := buildinfo.Command("bunker", "")
	addBuild(root)
	in := strings.NewReader(privateMarker)
	var out bytes.Buffer
	root.SetIn(in)
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	selected, err := root.ExecuteContextC(t.Context())
	if selected == nil || selected.Name() != args[0] || err != want {
		t.Fatalf("%s returned unexpected error category, wanted %v", args[0], want)
	}
	if out.Len() != 0 || strings.Contains(err.Error(), privateMarker) || in.Len() != len(privateMarker) {
		t.Fatal("build command disclosed input, printed output or consumed approval stdin")
	}
}

func TestBuildCLIConsentAndFlags(t *testing.T) {
	dir := t.TempDir()
	for _, command := range []string{"author-build", "review-build", "verify-build"} {
		t.Run(command, func(t *testing.T) {
			args := buildArgs(command, dir)
			buildFailure(t, errInput, args)
			for i, arg := range args {
				if !strings.HasPrefix(arg, "--") {
					continue
				}
				t.Run(arg[2:], func(t *testing.T) {
					end := i + 2
					if arg == "--public-source" {
						end = i + 1
					}
					buildFailure(t, errBuildPins, slices.Delete(slices.Clone(args), i, end))
					buildFailure(t, errBuildPins, append(slices.Clone(args), args[i:end]...))
					var invalid []string
					switch arg {
					case "--public-source":
						buildFailure(t, errInput, slices.Replace(slices.Clone(args), i, end, arg+"=true"))
						invalid = []string{"", "false", "1", "TRUE", privateMarker}
					case "--index", "--lib":
						invalid = []string{"", "-"}
					case "--template-root", "--cache":
						invalid = []string{"", "-", "/", privateMarker, dir + "/", dir + "/../" + privateMarker}
					default:
						invalid = []string{"", privateMarker, strings.Repeat("ab", 31), strings.Repeat("0", 64), strings.Repeat("AB", 32)}
					}
					for _, value := range invalid {
						buildFailure(t, errBuildPins, slices.Replace(slices.Clone(args), i, end, arg+"="+value))
					}
				})
			}
			for i := 1; i < len(args) && !strings.HasPrefix(args[i], "--"); i++ {
				buildFailure(t, errBuildPins, slices.Delete(slices.Clone(args), i, i+1))
				for _, path := range []string{"", "-"} {
					buildFailure(t, errBuildPins, slices.Replace(slices.Clone(args), i, i+1, path))
				}
			}
			for _, extra := range []string{privateMarker, "--unknown=" + privateMarker} {
				buildFailure(t, errBuildPins, append(slices.Clone(args), extra))
			}
			// A reviewer cannot choose the author's window. An author
			// cannot override the generated session identity.
			if command == "author-build" {
				buildFailure(t, errBuildPins, append(slices.Clone(args), "--author", strings.Repeat("a2", 32)))
			} else {
				buildFailure(t, errBuildPins, append(slices.Clone(args), "--lifetime", "300"))
			}
		})
	}
}

func TestBuildCLICounters(t *testing.T) {
	dir := t.TempDir()
	args := buildArgs("author-build", dir)
	check := func(want error, flags ...string) {
		t.Helper()
		buildFailure(t, want, append(slices.Clone(args), flags...))
	}
	previous := strings.Repeat("ab", 32)
	check(errInput, "--generation", "1", "--lifetime", "1")
	check(errInput, "--generation", "2", "--previous", previous, "--lifetime", "3600")
	check(errInput, "--generation", "9223372036854775807", "--previous", previous)
	check(errBuildPins, "--generation", "9223372036854775808", "--previous", previous)
	check(errBuildPins, "--generation", "2")
	check(errBuildPins, "--previous", previous)
	check(errBuildPins, "--generation", "1", "--previous", previous)
	check(errBuildPins, "--generation", "2", "--previous", strings.Repeat("0", 64))
	check(errBuildPins, "--generation", "2", "--previous", strings.ToUpper(previous))
	check(errBuildPins, "--generation", "2", "--previous", previous, "--previous", previous)
	check(errBuildPins, "--lifetime", "3601")
	for _, name := range []string{"--generation", "--lifetime"} {
		check(errBuildPins, name, "1", name, "1")
		for _, bad := range []string{"", "0", "01", "+1", "-1", "1.0", "18446744073709551616", privateMarker} {
			check(errBuildPins, name, bad)
		}
	}
}

func TestBuildCLILocalFiles(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, privateMarker)
	if err := os.WriteFile(file, []byte(privateMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	empty, over, link, fifo := file+".empty", file+".large", file+".link", file+".pipe"
	for _, path := range []string{empty, over} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Truncate(over, (256<<10)+1); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	args := buildArgs("author-build", dir)
	index, lib := slices.Index(args, "--index")+1, slices.Index(args, "--lib")+1
	args[index], args[lib] = file, file
	for _, path := range []string{dir, file + ".missing", empty, over, link, fifo} {
		for _, pos := range []int{index, lib} {
			buildFailure(t, errInput, slices.Replace(slices.Clone(args), pos, pos+1, path))
		}
	}
	// Source flags are valid. The anonymous pipe is required before
	// even the first request can reach the daemon.
	buildFailure(t, errBuildApproval, slices.Replace(slices.Clone(args), 1, 2, file))
}

func TestBuildCLIExistingCommands(t *testing.T) {
	startPaperNode(t)
	manifest, err := os.ReadFile("../../../paper-index.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"validate", "-"}, {"version"}, {"plan", "--help"}, {"verify-plan", "--help"}} {
		run := func(withBuild bool) string {
			root := buildinfo.Command("bunker", "")
			root.AddCommand(validateCommand(), verifyCommand(), verifyReleaseCommand(), verifyActivationCommand())
			addControl(root)
			if withBuild {
				addBuild(root)
			}
			var out bytes.Buffer
			root.SetIn(bytes.NewReader(manifest))
			root.SetOut(&out)
			root.SetErr(&out)
			root.SetArgs(args)
			if err := root.ExecuteContext(t.Context()); err != nil || out.Len() == 0 {
				t.Fatalf("%s unavailable", args[0])
			}
			return out.String()
		}
		if run(true) != run(false) {
			t.Fatalf("%s output changed after build command registration", args[0])
		}
	}
}
