//go:build darwin && arm64 && cgo && builder_vm

package api

import "context"

type macHarness struct {
	actor, root string
	control     *control
	consent     func(context.Context, string) bool
}

// Durable, private journal. Inputs are public, and the owner vault and
// signing history live separately. No credentials enter this record.
type harnessJob struct {
	adapter                                              *macHarness
	Version                                              int
	ID, Actor                                            string
	RequestPin, Language, Source, Input, Expected, Route string
	Component, Receipt                                   string
	Phase                                                string
	Agent, Owner                                         string
	Plan                                                 harnessPlan
	Signed                                               string
	Activation, ActivationApproval                       string
	// Older pending placements omitted the memory field in their
	// idempotent request. Preserve those exact bytes on recovery.
	TrialMemory uint64 `json:",omitempty"`
}

type harnessPlan struct {
	Release    string `json:"release_sha256"`
	Payload    string `json:"release_hex"`
	Component  string `json:"component_sha256"`
	Receipt    string `json:"receipt_sha256"`
	Agent      string `json:"agent"`
	Routes     []string
	Generation uint64
	Expires    int64
}
