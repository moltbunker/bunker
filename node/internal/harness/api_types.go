// Package harness implements the bounded local agent contract. The two
// transports share the same validation, actions and operation IDs.
package harness

import "encoding/json"

const MaxRequest = 896 << 10

type Request struct {
	Version   int    `json:"version"`
	Operation string `json:"operation"`
	ID        string `json:"operation_id,omitempty"`
	Language  string `json:"language,omitempty"`
	Source    string `json:"source,omitempty"`
	Route     string `json:"route,omitempty"`
	Input     string `json:"input,omitempty"`
	Expected  string `json:"expected,omitempty"`
	Component string `json:"component_sha256,omitempty"`
	Release   string `json:"release_sha256,omitempty"`
}

// Result is an allowlist, separate from the durable record. Never include
// caller text, signing packets, file names or tool diagnostics here. A reply
// is untrusted public output and can include arbitrary control characters.
type Result struct {
	Version    int      `json:"version"`
	Operation  string   `json:"operation"`
	ID         string   `json:"operation_id,omitempty"`
	State      string   `json:"state"`
	Phase      string   `json:"phase"`
	Reason     string   `json:"reason,omitempty"`
	Languages  []string `json:"local_recipes,omitempty"`
	Scope      string   `json:"scope,omitempty"`
	Component  string   `json:"component_sha256,omitempty"`
	Receipt    string   `json:"receipt_sha256,omitempty"`
	Source     string   `json:"source_sha256,omitempty"`
	Language   string   `json:"language,omitempty"`
	Route      string   `json:"route,omitempty"`
	Release    string   `json:"release_sha256,omitempty"`
	Activation string   `json:"activation_sha256,omitempty"`
	Provider   string   `json:"provider,omitempty"`
	Expires    int64    `json:"expires,omitempty"`
	Observed   int64    `json:"observed_at,omitempty"`
	Reply      *string  `json:"reply,omitempty"`
	ReplyHash  string   `json:"reply_sha256,omitempty"`
	Serving    *int     `json:"serving,omitempty"`
	Running    *bool    `json:"running,omitempty"`
	Active     *bool    `json:"active,omitempty"`
	Attempts   int      `json:"attempts_reserved,omitempty"`
}

type object = map[string]any

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}
