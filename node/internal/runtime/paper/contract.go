// Package paper describes the one public, read-only local reference service.
// Neither its artifact nor its authority is selected by an RPC caller.
package paper

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	ComponentSHA256 = "9f7651f28bb3e00ba5853c558673c6e534d615560690e1c47d557c60fb9523eb"
	ComponentBytes  = 29083
	MaxInput        = 262144
	MaxReply        = 65536
	// Covers one full v1 application exchange, including the challenge
	// and fixed headers. The transport checks this against its framing.
	MaxExchangeBytes = MaxInput + MaxReply + 337
)

var (
	ErrInput   = errors.New("invalid paper query")
	ErrMissing = errors.New("document unavailable")
	ErrBusy    = errors.New("paper service busy")
	documentID = regexp.MustCompile("^p[0-9]{3}$")
)

// Service is installed by the daemon operator for this profile lifetime.
type Service interface {
	Query(ctx context.Context, route string, payload []byte) ([]byte, error)
}

func ValidInput(route string, input []byte) bool {
	if len(input) > MaxInput || !utf8.Valid(input) {
		return false
	}
	switch route {
	case "search":
		return true
	case "document":
		return documentID.Match(input)
	}
	return false
}

func ValidReply(route string, reply []byte) bool {
	if reply == nil || len(reply) > MaxReply || !utf8.Valid(reply) {
		return false
	}
	text := string(reply)
	switch route {
	case "document":
		return text != "" && strings.IndexFunc(text, unicode.IsControl) < 0
	case "search":
		if text == "" {
			return true
		}
		var previous string
		for id := range strings.SplitSeq(text, "\n") {
			if !documentID.MatchString(id) || id <= previous {
				return false
			}
			previous = id
		}
		return true
	}
	return false
}
