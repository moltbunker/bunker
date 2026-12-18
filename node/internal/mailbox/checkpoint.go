package mailbox

import "bunker.local/node/internal/storage"

// Checkpoints exposes only the recovery operations to the trusted owner
// controller. No mailbox stream or guest method can invoke them.
func (o *Owner) Checkpoints() storage.CheckpointJournal {
	return o.writer.Checkpoints()
}

// WithChannel enrolls another independently pinned slot on the same
// private stream. All deliveries share one recovery and write gate.
func (o *Owner) WithChannel(c Channel) (*Owner, error) {
	e := o.local
	old := e.channel
	if c.Agent != old.Agent || c.Owner != old.Owner || c.Recipient != old.Recipient ||
		c.RecipientBox != old.RecipientBox || c.Slot.Network != old.Slot.Network {
		return nil, ErrDenied
	}
	next, err := newEndpoint(c, e.db, e.signer, e.box, e.clock.source, true)
	if err != nil {
		return nil, err
	}
	next.clock = e.clock
	return &Owner{local: next, writer: o.writer}, nil
}
