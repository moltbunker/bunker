package main

import (
	"context"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/mailbox"
	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/storage"
	"github.com/spf13/cobra"
)

var errMailbox = errors.New("mailbox slot unavailable")

type mailboxOptions []mailbox.Slot

// Each grant is public routing metadata supplied by the operator.
// No message IDs, agent IDs, plaintext digests or decryption keys.
func (o *mailboxOptions) flags(cmd *cobra.Command) {
	cmd.Flags().Func("mailbox-slot", "Provide storage only for token/uploader/collector/B/C/start/end (lowercase hex, Unix seconds, repeatable)", func(raw string) error {
		if len(*o) >= 256 || len(raw) > 360 {
			return errMailbox
		}
		parts := strings.Split(raw, "/")
		if len(parts) != 7 {
			return errMailbox
		}
		var s mailbox.Slot
		for i, key := range []*[32]byte{&s.Token, (*[32]byte)(&s.Uploader), (*[32]byte)(&s.Collector), (*[32]byte)(&s.Providers[0]), (*[32]byte)(&s.Providers[1])} {
			if !readerDigest(parts[i], key) {
				return errMailbox
			}
		}
		for i, target := range []*int64{&s.Starts, &s.Ends} {
			value, err := strconv.ParseInt(parts[i+5], 10, 64)
			if err != nil || value <= 0 || strconv.FormatInt(value, 10) != parts[i+5] {
				return errMailbox
			}
			*target = value
		}
		if s.Starts >= s.Ends {
			return errMailbox
		}
		for _, prior := range *o {
			if s.Token == prior.Token {
				return errMailbox
			}
		}
		*o = append(*o, s)
		return nil
	})
}

func (o mailboxOptions) matches(cfg p2p.Config) bool {
	if !cfg.Enabled || len(o) == 0 || len(o) > 256 {
		return false
	}
	allowed := make(map[policy.Key]bool)
	for _, s := range o {
		s.Network = cfg.Network
		if s.StorageKey() == ([32]byte{}) || s.Ends <= time.Now().Unix() {
			return false
		}
		allowed[s.Uploader] = true
		allowed[s.Collector] = true
	}
	if len(allowed) != len(cfg.Invited) {
		return false
	}
	for _, k := range cfg.Invited {
		if len(k) != 32 || !allowed[policy.Key(k)] {
			return false
		}
		delete(allowed, policy.Key(k))
	}
	return len(allowed) == 0
}

type relayClock struct{}

func (relayClock) Now() time.Time { return time.Now() }

const (
	mailboxMemory  = 1 << 20
	mailboxDisk    = 32 << 20
	mailboxTraffic = 36 << 10
)

type scheduledMailbox struct {
	*mailbox.Relay
	capacity *scheduler.Scheduler
}

func (o mailboxOptions) prepare(ctx context.Context, dir string, cfg *p2p.Config, db *storage.Store, id *peer.Identity, capacity *scheduler.Scheduler, limits settings.Limits) error {
	if limits.MaxJobs == 0 || limits.MemoryBytes < mailboxMemory || limits.StorageBytes < mailboxDisk ||
		limits.TrafficBytesPerSecond < mailboxTraffic {
		return errMailbox
	}
	slots := make([]mailbox.Slot, len(o))
	for i, s := range o {
		s.Network = cfg.Network
		slots[i] = s
	}
	server, err := mailbox.NewRelay(db, id, relayClock{}, slots...)
	if err != nil {
		return errMailbox
	}
	if err = monitor.SampleOnce(ctx, dir, capacity); err != nil {
		return errCheckTelemetry
	}
	cfg.MailboxOnly = true
	cfg.Mailbox = &scheduledMailbox{server, capacity}
	return nil
}

// Admit each bounded operation through the daemon scheduler. Reserve an
// entire traffic frame before any SQLite mutation or response. The global
// rate window survives per-stream reservation release and re-admission.
func (m *scheduledMailbox) ExchangeMailbox(ctx context.Context, remote []byte, r p2p.MailboxRequest) ([]byte, error) {
	if !r.Valid() {
		return nil, errMailbox
	}
	hold, err := m.capacity.Reserve(ctx, scheduler.Job{ID: "mail-" + hex.EncodeToString(r.Challenge[:]),
		MemoryBytes: mailboxMemory, StorageBytes: mailboxDisk, TrafficBytesPerSecond: mailboxTraffic})
	if err != nil {
		return nil, errMailbox
	}
	defer hold.Release()
	if err = hold.ConsumeTraffic(ctx, mailboxTraffic); err != nil {
		return nil, errMailbox
	}
	return m.Relay.ExchangeMailbox(ctx, remote, r)
}
