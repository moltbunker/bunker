package main

import (
	"context"
	"log/slog"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/storage"
)

// remembered lets a node that reaches other computers keep, in its profile,
// the address at which it last reached each invited peer directly, and go
// back there after a restart. The addresses are hints, so a file that
// cannot be read is said and passed over: the next peer reached replaces it.
func (o peerOptions) remembered(ctx context.Context, dir string, cfg *p2p.Config, log *slog.Logger) {
	if o.reach != "network" || o.meet || len(cfg.Invited) == 0 {
		return
	}
	kept, err := storage.KeptMet(dir)
	if err != nil {
		log.WarnContext(ctx, "peers_met_unreadable")
	}
	for _, m := range kept {
		cfg.Met = append(cfg.Met, p2p.Contact{PublicKey: m.Public, Addrs: []string{m.Address}})
	}
	cfg.Remember = func(met []p2p.Contact) {
		out := make([]storage.Met, 0, len(met))
		for _, c := range met {
			if len(c.Addrs) == 1 {
				out = append(out, storage.Met{Public: c.PublicKey, Address: c.Addrs[0]})
			}
		}
		if err := storage.KeepMet(dir, out); err != nil {
			log.WarnContext(ctx, "peers_met_not_kept")
			return
		}
		log.InfoContext(ctx, "peers_met", slog.Int("count", len(out)))
	}
}
