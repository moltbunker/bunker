//go:build !linux && (!darwin || !cgo)

package projects

import (
	"context"

	v1 "bunker.local/node/internal/rpc/controlv1"
)

func Create(context.Context, string, *v1.CreateProjectRequest, [32]byte, func([32]byte) error) error {
	return ErrDestination
}
