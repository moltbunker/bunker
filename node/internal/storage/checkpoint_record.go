package storage

import (
	"bytes"
	"encoding/binary"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/recovery"
	"bunker.local/node/internal/storage/statedb"
)

// LogicalRevision is inert history. Commands are the original proposals.
// They must be reconciled, never scheduled from checkpoint data.
type LogicalRevision struct {
	Inbox, PayloadDigest, PolicyHead policy.Digest
	Generation                       uint64
	Input, State, Reply              []byte
	Proposals                        []HistoricalCommand
}

type HistoricalCommand struct {
	Operation policy.Digest
	Body      []byte
}

const logicalDomain = "bunker/owner-event/v1\x00"

// A single event may exceed the control-record bound. Use a fixed order
// with big-endian byte lengths and keep the result inside the data box.
func (w *Writer) encodeRevision(row statedb.OwnerEvent, commands []statedb.OwnerOutbox) ([]byte, error) {
	// Reserve the exact space for all fields before writing any plaintext.
	size := len(logicalDomain) + 104 + 12 + 1 + len(row.InputBox) + len(row.StateBox) + len(row.ReplyBox) - 3*40
	for _, cmd := range commands {
		size += 32 + 4 + len(cmd.CommandBox) - 40
	}
	if size <= 0 || size > recovery.MaxCiphertext-40 {
		return nil, ErrWriterStale
	}
	raw := make([]byte, 0, size)
	raw = append(raw, logicalDomain...)
	raw = append(raw, row.InboxID...)
	raw = append(raw, row.PayloadDigest...)
	raw = append(raw, row.Authority...)
	raw = binary.BigEndian.AppendUint64(raw, uint64(row.Generation))
	field := func(kind string, ordinal int, box []byte) error {
		value, err := w.open(row, kind, ordinal, box)
		if err != nil {
			return err
		}
		raw = binary.BigEndian.AppendUint32(raw, uint32(len(value)))
		raw = append(raw, value...)
		clear(value)
		return nil
	}
	for _, part := range []struct {
		name string
		box  []byte
	}{{"input", row.InputBox}, {"state", row.StateBox}, {"reply", row.ReplyBox}} {
		if err := field(part.name, 0, part.box); err != nil {
			clear(raw)
			return nil, err
		}
	}
	raw = append(raw, byte(len(commands)))
	for i, cmd := range commands {
		raw = append(raw, cmd.OperationID...)
		if err := field("send", i, cmd.CommandBox); err != nil {
			clear(raw)
			return nil, err
		}
	}
	if len(raw) != size {
		clear(raw)
		return nil, ErrWriterStale
	}
	return raw, nil
}

// decodeRevision borrows its authenticated plaintext buffer. The caller
// clears it after use. This parser never opens or changes a local journal.
func decodeRevision(raw []byte, a recovery.Authority, rev uint64, prog OwnerProgram, limits policy.Limits) (LogicalRevision, error) {
	return decodeScopedRevision(raw, a, rev, prog, limits, prog.Scope(a.Network, a.Owner, a.Audience))
}

func decodeScopedRevision(raw []byte, a recovery.Authority, rev uint64, prog OwnerProgram, limits policy.Limits, scope policy.Scope) (LogicalRevision, error) {
	bad := recovery.ErrCheckpoint
	if len(raw) > recovery.MaxCiphertext-40 || len(raw) < len(logicalDomain)+104 ||
		!bytes.HasPrefix(raw, []byte(logicalDomain)) || rev == 0 || prog.Agent != a.Agent || prog.Schema != a.Schema || prog.Release != a.Release ||
		scope.Resource != a.Program || scope.Destination != a.Stream {
		return LogicalRevision{}, bad
	}
	raw = raw[len(logicalDomain):]
	out := LogicalRevision{Inbox: policy.Digest(raw[:32]), PayloadDigest: policy.Digest(raw[32:64])}
	out.PolicyHead = policy.Digest(raw[64:96])
	out.Generation = binary.BigEndian.Uint64(raw[96:104])
	if out.Generation == 0 || out.Generation > a.Generation || out.PolicyHead == (policy.Digest{}) ||
		out.Generation == a.Generation && (out.PolicyHead != a.Head || a.HistoricalEvent != nil) ||
		out.Generation < a.Generation && a.HistoricalEvent == nil {
		return LogicalRevision{}, bad
	}
	raw = raw[104:]
	read := func(maxSize int) []byte {
		if len(raw) < 4 {
			return nil
		}
		n := int(binary.BigEndian.Uint32(raw[:4]))
		if n < 0 || n > maxSize || n > len(raw)-4 {
			return nil
		}
		v := raw[4 : 4+n : 4+n]
		raw = raw[4+n:]
		return v
	}
	out.Input = read(min(int(limits.InputBytes), 1<<18))
	out.State = read(min(int(prog.StateBytes), 1<<20))
	reply := read(1 + min(int(limits.ReplyBytes), 1<<20))
	if out.Input == nil || out.State == nil || ownerDigest("payload", out.Input) != out.PayloadDigest ||
		len(reply) == 0 || reply[0] > 1 || reply[0] == 0 && len(reply) != 1 ||
		len(raw) == 0 || uint32(raw[0]) > min(prog.MaxCommands, 64) {
		return LogicalRevision{}, bad
	}
	if reply[0] == 1 {
		out.Reply = reply[1:]
	}
	count := int(raw[0])
	raw = raw[1:]
	left := 1 << 20
	row := statedb.OwnerEvent{Stream: a.Stream[:], Program: a.Program[:], Revision: int64(rev), InboxID: out.Inbox[:], PayloadDigest: out.PayloadDigest[:]}
	for i := range count {
		if len(raw) < 32 || policy.Digest(raw[:32]) != operationID(row, i) {
			return LogicalRevision{}, bad
		}
		op := policy.Digest(raw[:32])
		raw = raw[32:]
		body := read(left)
		if body == nil {
			return LogicalRevision{}, bad
		}
		left -= len(body)
		out.Proposals = append(out.Proposals, HistoricalCommand{op, body})
	}
	if len(raw) != 0 {
		return LogicalRevision{}, bad
	}
	return out, nil
}
