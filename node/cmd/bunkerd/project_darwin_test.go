//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProjectFile(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write := func(text string) {
		if err := os.WriteFile(filepath.Join(dir, projectFile), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	good := `{"name":"a","language":"python","source":"agent.py","test":{"route":"upper","input":"x","reply":"X"}}`
	write(good)
	if pr, err := readProject(dir); err != nil || pr.Language != "python" || pr.Test.Reply != "X" {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(good, "agent.py", "../agent.py", 1), strings.Replace(good, "agent.py", "sub/agent.py", 1),
		strings.Replace(good, "agent.py", ".hidden", 1), strings.Replace(good, "python", "cobol", 1),
		strings.Replace(good, "upper", "Upper Case", 1), strings.Replace(good, `"name":"a",`, `"name":"a","extra":1,`, 1),
		good + good, good + "]", good + "}", "", "[]", strings.Replace(good, `"x"`, `"`+strings.Repeat("x", 1025)+`"`, 1),
	} {
		write(bad)
		if _, err := readProject(dir); err == nil {
			t.Errorf("accepted %.60s", bad)
		}
	}
}
