//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"

	"bunker.local/node/internal/api"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

func platformDiagnostics(ctx context.Context, builder api.Builder, r *v1.DiagnosticsReply) {
	_, err := pinnedSibling(ctx, "bunker-owner", macOwnerPin)
	r.Signer = err == nil
	b, ok := builder.(*macBuilder)
	if !ok {
		return
	}
	for _, lang := range []string{"c", "rust", "typescript", "javascript", "python", "go"} {
		if ctx.Err() != nil {
			return
		}
		if b.kit.Available(lang) {
			r.Recipes = append(r.Recipes, lang)
		}
	}
}
