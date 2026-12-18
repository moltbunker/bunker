//go:build darwin && arm64 && cgo && builder_vm

package main

import "context"

// Standalone releases retain the original v1/v2 component size limit.
func (b *macBuilder) InspectWasmRelease(ctx context.Context, dir string) ([]byte, []byte, error) {
	raw, data, _, err := b.kit.InspectContents(ctx, dir, 2<<20)
	return raw, data, err
}
