package profile

import "errors"

var (
	ErrLimitsArgs       = errors.New("invalid provider limits request")
	ErrLimitsConflict   = errors.New("provider limits changed")
	ErrOperatorSettings = errors.New("settings outside desktop management")
)

// ProviderLimits identifies the exact local ceiling document reviewed by
// the operator. An absent document has preset unset and the empty digest.
type ProviderLimits struct {
	Preset   string `json:"preset"`
	Revision string `json:"revision"`
}
