//go:build darwin && arm64 && cgo && builder_vm

package main

import "bunker.local/node/internal/wasmapp"

type sourceProposal struct {
	Author string `json:"author_component_sha256"`
	Route  string `json:"route"`
	Input  string `json:"input_sha256"`
	Source string `json:"source_sha256"`
}

type localBuildReceipt = wasmapp.Receipt

type wasmCreateRequest struct {
	Source string `json:"source"`
	Input  string `json:"input"`
}

type wasmCreateResult struct {
	Receipt localBuildReceipt `json:"receipt"`
	Reply   []byte            `json:"reply_base64"`
}
