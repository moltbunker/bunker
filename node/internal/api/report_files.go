//go:build linux || (darwin && cgo)

package api

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"bunker.local/node/internal/observe"
	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/rpc"
)

var reportAgent = regexp.MustCompile("^[0-9a-f]{16}$")

// The recorder has fixed locations. Never walk downloaded source, user
// workspaces, credentials, or arbitrary folders named logs.
func reportFolders(root string) []string {
	out := []string{filepath.Join(root, "logs")}
	dir := filepath.Join(root, "agents")
	fd, err := privatefs.OpenDir(dir)
	if err != nil {
		return out
	}
	f := os.NewFile(uintptr(fd), dir)
	defer f.Close()
	agents, _ := f.ReadDir(rpc.MaxAgents * 2)
	for _, agent := range agents {
		if !agent.IsDir() || !reportAgent.MatchString(agent.Name()) {
			continue
		}
		for _, name := range []string{"primary-1", "primary-2", "primary-3", "spare-1", "spare-2", "spare-3", "observer", "reader"} {
			path := filepath.Join(dir, agent.Name(), name, "logs")
			if privatefs.RuntimeDir(path) {
				out = append(out, path)
			}
			if len(out) >= 64 {
				return out
			}
		}
	}
	return out
}

func reportRecords(ctx context.Context, dir string) (out []reportRecord) {
	if !privatefs.RuntimeDir(dir) {
		return nil
	}
	for _, name := range []string{"steps.old.jsonl", "steps.jsonl"} {
		f, err := privatefs.OpenFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		info, err := f.Stat()
		if err != nil || info.Mode() != 0600 || info.Size() > 2*observe.MaxFileBytes || !privatefs.Empty(f) {
			f.Close()
			continue
		}
		st := info.Sys().(*syscall.Stat_t)
		if st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
			f.Close()
			continue
		}
		in := bufio.NewReaderSize(io.LimitReader(f, info.Size()), 8192)
		for ctx.Err() == nil {
			line, long, err := in.ReadLine()
			if err != nil {
				break
			}
			if long {
				for long && err == nil {
					_, long, err = in.ReadLine()
				}
				continue
			}
			if step, ok := observe.ReportRecord(line); ok {
				out = append(out, reportRecord{line: bytes.Clone(line), end: step.End})
			}
		}
		f.Close()
	}
	return out
}
