package api

import (
	"context"
	"crypto/sha256"
	"time"

	"bunker.local/node/internal/storage"
)

// Called once before publishing the local listener, with the exclusive
// profile lock held. A disabled lifecycle role is never loaded into memory.
func (a *auth) enroll(ep endpoint, cfg Config) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	old, requireExisting, err := cfg.State.ControlEnrollment(ctx)
	if err != nil {
		return ErrLocal
	}
	var next storage.ControlPins
	for _, role := range []struct {
		name   string
		target *[sha256.Size]byte
		create bool
	}{
		{"cli", &next.CLI, !requireExisting},
		{"desktop", &next.Desktop, !requireExisting},
		{"lifecycle", &next.Lifecycle, old.Lifecycle == [sha256.Size]byte{}},
	} {
		if role.name == "lifecycle" && !cfg.DesktopLifecycle {
			continue
		}
		key, err := ep.key(role.name, role.create)
		if err != nil {
			return ErrLocal
		}
		*role.target = sha256.Sum256(key[:])
		a.keys[role.name] = key
		clear(key[:])
	}
	if cfg.State.BindControl(ctx, next) != nil {
		return ErrLocal
	}
	return nil
}
