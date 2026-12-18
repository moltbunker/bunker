//go:build darwin && !cgo

package build

// Permission bits alone cannot establish a private launch directory.
func checkPrivateBootDir(string) error { return ErrEnvironment }
