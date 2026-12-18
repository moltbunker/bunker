//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The standalone builder kit has a separate daemon beside its CLI.
var macPaperDaemon string

// The pinned sibling reports only a fresh local endpoint on stdout.
// All inputs and results travel through the signed control method.
func launchStopped[T any](parent context.Context, dir, method, prefix string, budget time.Duration, rejected error, call func(context.Context, string) (*T, error)) (*T, error) {
	if dir == "/" || dir != filepath.Clean(dir) || !filepath.IsAbs(dir) {
		return nil, rejected
	}
	name, pin := "bunkerd", macHarnessDaemon
	if method == "paper-control" && macPaperDaemon != "" {
		name, pin = "bunkerd-builder", macPaperDaemon
	}
	daemon, err := bundledTool(name)
	if err != nil || !harnessPinned(parent, daemon, pin) {
		return nil, errors.New("the matching maintenance daemon is unavailable")
	}
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	process := exec.CommandContext(ctx, daemon, method, "--profile", dir)
	process.Dir, process.Env = "/", []string{}
	process.Cancel = func() error { return process.Process.Signal(os.Interrupt) }
	process.WaitDelay = 4 * time.Second
	pipe, err := process.StdoutPipe()
	if err != nil {
		return nil, rejected
	}
	if process.Start() != nil {
		pipe.Close()
		return nil, rejected
	}
	timeout := time.AfterFunc(5*time.Second, func() { _ = pipe.Close() })
	line, err := bufio.NewReaderSize(pipe, 256).ReadSlice('\n')
	timeout.Stop()
	_ = pipe.Close()
	endpoint := strings.TrimSuffix(string(line), "\n")
	if filepath.Dir(endpoint) == "/tmp" {
		endpoint = "/private" + endpoint
	}
	var reply *T
	if err != nil || filepath.Clean(endpoint) != endpoint || filepath.Dir(endpoint) != "/private/tmp" || !strings.HasPrefix(filepath.Base(endpoint), prefix) {
		err = rejected
	} else {
		reply, err = call(ctx, endpoint)
	}
	if err != nil {
		cancel()
	}
	wait := process.Wait()
	if parent.Err() != nil {
		return nil, parent.Err()
	}
	if err != nil {
		return nil, err
	}
	if wait != nil {
		return nil, rejected
	}
	return reply, nil
}
