//go:build linux && !amd64 && !arm64

package runtime

func restrictSyscalls() bool { return false }
