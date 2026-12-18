package main

import (
	"slices"
	"testing"
)

func checkControllerArgs(t *testing.T, name string, extra []string) {
	t.Helper()
	// Deliberately omit the source files. A syntactically valid invocation
	// must reach the file reader without opening any private profile.
	args := buildArgs("verify-build", t.TempDir())
	buildFailure(t, errBuildPins, append(slices.Clone(args), extra...))
	args[0] = name
	args = append(args, extra...)
	buildFailure(t, errInput, args)
	for _, flag := range []string{"--public-source", "--agent", "--author", "--review", "--head", "--profile"} {
		i := slices.Index(args, flag)
		n := 2
		if flag == "--public-source" {
			n = 1
		}
		want := errBuildPins
		if flag == "--profile" {
			want = errBuildDirectories
		}
		buildFailure(t, want, slices.Delete(slices.Clone(args), i, i+n))
		buildFailure(t, errBuildPins, append(slices.Clone(args), args[i:i+n]...))
	}
	for i := 0; i < len(extra); i += 2 {
		at := len(args) - len(extra) + i
		want := errBuilderMedia
		switch extra[i] {
		case "--profile", "--workspace", "--output":
			want = errBuildDirectories
		}
		buildFailure(t, want, slices.Replace(slices.Clone(args), at+1, at+2, privateMarker))
	}
}

func TestBuildCLIAcceptHead(t *testing.T) {
	checkControllerArgs(t, "accept-build-head", []string{"--profile", t.TempDir()})
}
