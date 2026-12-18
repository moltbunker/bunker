package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"sync/atomic"

	"bunker.local/node/internal/appclient"
	"bunker.local/node/internal/p2p"
)

// Install only a narrow callback before starting the listener. It cannot
// accept anything until local enrollment and reader recovery both finish.
type watchInbox struct {
	reader atomic.Pointer[appclient.Reader]
}

func (in *watchInbox) configure(watchers []string, input *appclient.ReaderConfig, cfg *p2p.Config) error {
	if len(watchers) == 0 {
		return nil
	}
	if input == nil || cfg == nil || !cfg.Enabled || cfg.Network != "research" || len(watchers) > 16 || cfg.Watch != nil || cfg.ProbeRelay || cfg.MailboxOnly || cfg.OutboundOnly {
		return errReader
	}
	allowed := make(map[[32]byte]bool, len(watchers))
	for _, value := range watchers {
		var key [32]byte
		if !readerDigest(value, &key) || allowed[key] {
			return errReader
		}
		for _, pin := range cfg.Invited {
			if bytes.Equal(pin, key[:]) {
				allowed[key] = true
				break
			}
		}
		if !allowed[key] {
			return errReader
		}
	}
	cfg.Watch = func(ctx context.Context, key ed25519.PublicKey, raw []byte) error {
		reader := in.reader.Load()
		if len(key) != 32 || !allowed[[32]byte(key)] || reader == nil {
			return p2p.ErrDenied
		}
		return reader.AcceptWatch(ctx, raw)
	}
	return nil
}
