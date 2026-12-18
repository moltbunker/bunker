package api

import "context"

// A single operation owns the profile's requester session. The control
// mutex protects the pointer and cancellation flag through callback exit.
type placementReservation struct {
	caller, deployment string
	cancel             context.CancelFunc
	canceled           bool
}
