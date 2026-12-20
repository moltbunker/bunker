//go:build !darwin && !linux

package tor

import "context"

func Offline(context.Context, int, func(context.Context, string) error) error {
	return errOffline
}
