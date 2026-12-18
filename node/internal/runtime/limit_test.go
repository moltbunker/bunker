//go:build integration && ((darwin && arm64 && cgo) || linux)

package runtime

import (
	"encoding/binary"
	"errors"
	"strings"
)

// isLimit reports a request that the worker itself ended at a limit: no
// kernel kill and no broken exchange.
func isLimit(err error) bool {
	return errors.Is(err, ErrWorker) && strings.Contains(err.Error(), "FAILURE_LIMIT") &&
		!errors.Is(err, ErrMemory) && !errors.Is(err, ErrProtocol)
}

// pages is the input of the grow agent: the page count it should reach.
func pages(n uint32) []byte { return binary.LittleEndian.AppendUint32(nil, n) }
