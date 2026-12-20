//go:build (darwin && cgo) || linux

package replicastore

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"

	"github.com/hashicorp/raft"
	"go.etcd.io/bbolt"
)

// Only live records are sent to a new replica. A raw database copy would
// also include stale pages. The Raft snapshot store checks the stream CRC.
type snapshot struct {
	tx *bbolt.Tx
}

const snapshotHeader = "bunker/replica-snapshot/v1\x00"

func (m *machine) Snapshot() (raft.FSMSnapshot, error) {
	if m.broken() {
		return nil, ErrUnavailable
	}
	// Pin a consistent read transaction. Persist streams it outside Raft's
	// apply loop without holding all records in memory.
	tx, err := m.db.Begin(false)
	if err != nil {
		return nil, ErrUnavailable
	}
	return &snapshot{tx}, nil
}

func (s *snapshot) Release() { _ = s.tx.Rollback() }

func (s *snapshot) Persist(sink raft.SnapshotSink) error {
	if err := s.write(sink); err != nil {
		_ = sink.Cancel()
		return err
	}
	return sink.Close()
}

func (s *snapshot) write(w io.Writer) error {
	if _, err := io.WriteString(w, snapshotHeader); err != nil {
		return err
	}
	if _, err := w.Write(s.tx.Bucket(meta).Get(revision)); err != nil {
		return err
	}
	var size [6]byte
	err := s.tx.Bucket(rows).ForEach(func(k, v []byte) error {
		binary.BigEndian.PutUint16(size[:], uint16(len(k)))
		binary.BigEndian.PutUint32(size[2:], uint32(len(v)))
		if _, err := w.Write(size[:]); err != nil {
			return err
		}
		if _, err := w.Write(k); err != nil {
			return err
		}
		_, err := w.Write(v)
		return err
	})
	if err != nil {
		return err
	}
	clear(size[:])
	_, err = w.Write(size[:])
	return err
}

func (m *machine) Restore(src io.ReadCloser) error {
	defer src.Close()
	m.lock.Lock()
	defer m.lock.Unlock()
	if m.broken() {
		return ErrUnavailable
	}
	r := bufio.NewReader(src)
	var header [len(snapshotHeader) + 8]byte
	if _, err := io.ReadFull(r, header[:]); err != nil || string(header[:len(snapshotHeader)]) != snapshotHeader {
		return m.fail()
	}
	if err := m.reset(binary.BigEndian.Uint64(header[len(snapshotHeader):])); err != nil {
		return m.fail()
	}
	var previous []byte
	done := false
	for !done {
		// Bound memory even on a full tier restore. A Bolt transaction retains
		// all values passed to Put until that transaction completes.
		err := m.db.Update(func(tx *bbolt.Tx) error {
			b := tx.Bucket(rows)
			for range 8 {
				var size [6]byte
				if _, err := io.ReadFull(r, size[:]); err != nil {
					return err
				}
				if size == [6]byte{} {
					if _, err := r.ReadByte(); err != io.EOF {
						return ErrUnavailable
					}
					done = true
					return nil
				}
				keyLen := binary.BigEndian.Uint16(size[:])
				valueLen := binary.BigEndian.Uint32(size[2:])
				if keyLen == 0 || keyLen > MaxKey || valueLen > MaxValue {
					return ErrUnavailable
				}
				k := make([]byte, keyLen)
				if _, err := io.ReadFull(r, k); err != nil || bytes.Compare(k, previous) <= 0 {
					return ErrUnavailable
				}
				previous = k
				v := make([]byte, valueLen)
				if _, err := io.ReadFull(r, v); err != nil {
					return err
				}
				if err := b.Put(k, v); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return m.fail()
		}
	}
	return nil
}
