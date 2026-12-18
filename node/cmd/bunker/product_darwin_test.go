//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"testing"

	"github.com/spf13/cobra"
)

// The commands of a packaged Mac build pass the same help checks.
func TestMacHelpHasWorkingExamples(t *testing.T) {
	if platformProduct != nil {
		t.Skip("covered by the general test in a packaged build")
	}
	testProduct = func(args ...string) *cobra.Command {
		platformProduct = macProduct
		defer func() { platformProduct = nil }()
		root, _ := productRoot(args...)
		return root
	}
	defer func() { testProduct = nil }()
	root := testProduct()
	for _, name := range helpOrder {
		if c, _, err := root.Find([]string{name}); err != nil || c == root || c.GroupID == "" {
			t.Errorf("%s is missing from the Mac help", name)
		}
	}
	checkHelp(t, root)
}
