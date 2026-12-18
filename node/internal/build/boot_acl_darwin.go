//go:build darwin && cgo

package build

import "bunker.local/node/internal/darwinacl"

func checkPrivateBootDir(path string) error {
	if !darwinacl.StrictDir(path) {
		return ErrEnvironment
	}
	return nil
}
