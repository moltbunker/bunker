//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"encoding/hex"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
)

// fleetSlot is the supervisor's live view of one clone.
type fleetSlot struct {
	Slot        int
	Provider    string
	Spare       string
	State       string
	Replacement bool
	Restarts    int
	Problem     v1.Clone_Problem
	Lease       int64 // Unix second at which the provider's last signed lease ends, or 0
}

type fleetView struct {
	Owner   string
	Release string
	Slots   [3]fleetSlot
}

type fleetKeys struct {
	Providers [3]string `json:"providers"`
	Spares    [3]string `json:"spares"`
	Reader    string    `json:"reader"`
	Observer  string    `json:"observer"`
}

type fleetSpec struct {
	dir             string
	keys            fleetKeys
	pin, activation [32]byte
	r               wasmapp.Release
	view            fleetView
	// Set when the clones do not all run on this computer.
	place *fleetPlace
}

// slotMode is what this computer does for one slot of a fleet.
type slotMode int

const (
	slotLocal     slotMode = iota // the clone and its spare run here
	slotWatch                     // both run on other computers. This one only asks them
	slotPrimary                   // the clone runs here and its spare elsewhere
	slotStandby                   // the spare runs here while the clone elsewhere is dark
	slotElsewhere                 // nothing of this slot is here
)

func (f *fleetSpec) mode(i int) slotMode {
	switch {
	case f.place == nil:
		return slotLocal
	case len(f.place.Nodes) > 0:
		return slotWatch
	case f.place.Slots[i] == rolePrimary:
		return slotPrimary
	case f.place.Slots[i] == roleSpare:
		return slotStandby
	}
	return slotElsewhere
}

func fleetHex(pin [32]byte) string { return hex.EncodeToString(pin[:]) }
