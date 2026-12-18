//go:build !darwin || !arm64 || !cgo

package api

import "os"

func captureRecoveryPeer(int) recoveryPeer         { return recoveryPeer{} }
func (recoveryPeer) open(uint32) (*os.File, error) { return nil, ErrLocal }
func (recoveryPeer) matches(*os.File, uint32) bool { return false }
