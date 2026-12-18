package build

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"bunker.local/node/internal/records"
)

func exportFixture(t *testing.T) *checkedPaper {
	t.Helper()
	component := []byte("public component fixture")
	record, err := records.Canonical(validationRecord{
		Domain: "bunker/local-paper-validation", Version: 1, Network: "test",
		Component: sha256.Sum256(component),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &checkedPaper{component: component, record: record}
}

func TestPaperExportExclusive(t *testing.T) {
	root, paper := bootSlotRoot(t), exportFixture(t)
	if !bootACLAvailable {
		if checkExportParent(root) == nil {
			t.Fatal("accepted unverifiable ACL")
		}
		return
	}
	if err := checkExportParent(root); err != nil {
		t.Fatal(err)
	}
	type result struct {
		path string
		err  error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			path, err := paper.export(t.Context(), root, context.Context.Err)
			results <- result{path, err}
		}()
	}
	first, second := <-results, <-results
	if first.err != nil {
		first, second = second, first
	}
	expected := filepath.Join(root, fmt.Sprintf("paper-%x", sha256.Sum256(paper.record)))
	if first.err != nil || first.path != expected || second.err != ErrEnvironment || second.path != "" {
		t.Fatal("expected exactly one published result", first, second)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 1 {
		t.Fatal("staging residue", err)
	}
	if info, err := os.Lstat(expected); err != nil || info.Mode() != os.ModeDir|0700 {
		t.Fatal("unsafe export directory", err)
	}
	if files, err := os.ReadDir(expected); err != nil || len(files) != 2 {
		t.Fatal("incomplete export", err)
	}
	for name, want := range map[string][]byte{"component.wasm": paper.component, "validation.cbor": paper.record} {
		path := filepath.Join(expected, name)
		if info, err := os.Lstat(path); err != nil || info.Mode() != 0600 {
			t.Fatal("unsafe output", name, err)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
			t.Fatal("incorrect output", name, err)
		}
	}
}

// Cancel when the first staged file exists, without relying on disk speed.
type cancelExport struct {
	context.Context
	cancel context.CancelFunc
	root   string
}

func (c cancelExport) Err() error {
	found, _ := filepath.Glob(filepath.Join(c.root, ".paper-*", "component.wasm"))
	if len(found) > 0 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestPaperExportRefusals(t *testing.T) {
	root, paper := bootSlotRoot(t), exportFixture(t)
	for _, invalid := range []*checkedPaper{
		nil, {}, {component: []byte("changed"), record: paper.record},
		{component: paper.component, record: append(bytes.Clone(paper.record), 0)},
		{component: make([]byte, maxExportComponent+1), record: paper.record},
		{component: paper.component, record: make([]byte, maxExportRecord+1)},
	} {
		if out, err := invalid.export(t.Context(), root, context.Context.Err); out != "" || err != ErrInput {
			t.Fatal("accepted invalid export", err)
		}
	}
	if !bootACLAvailable {
		t.Skip("verified private directories require cgo")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if out, err := paper.export(cancelExport{ctx, cancel, root}, root, context.Context.Err); out != "" || err != context.Canceled {
		t.Fatal("cancellation", err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatal("incomplete cancellation cleanup", err)
	}
	if out, err := paper.export(t.Context(), root, func(context.Context) error { return context.DeadlineExceeded }); out != "" || err != context.DeadlineExceeded {
		t.Fatal("published despite revoked grant", err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatal("revocation retained staged output", err)
	}
	alias := root + "-alias"
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{alias, root + "/.", "relative"} {
		if checkExportParent(path) == nil {
			t.Fatal("accepted unsafe parent")
		}
		if out, err := paper.export(t.Context(), path, context.Context.Err); out != "" || err != ErrEnvironment {
			t.Fatal("unsafe parent", err)
		}
	}
	target := bootSlotRoot(t)
	name := filepath.Join(root, fmt.Sprintf("paper-%x", sha256.Sum256(paper.record)))
	if err := os.Symlink(target, name); err != nil {
		t.Fatal(err)
	}
	if out, err := paper.export(t.Context(), root, context.Context.Err); out != "" || err != ErrEnvironment {
		t.Fatal("unexpected publication", err)
	}
	if got, err := os.Readlink(name); err != nil || got != target {
		t.Fatal("overwrote symlink", err)
	}
	if entries, err := os.ReadDir(target); err != nil || len(entries) != 0 {
		t.Fatal("followed symlink", err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 1 {
		t.Fatal("unexpected files", err)
	}
}
