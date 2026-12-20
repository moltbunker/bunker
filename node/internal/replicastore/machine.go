//go:build (darwin && cgo) || linux

package replicastore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/hashicorp/raft"
	"go.etcd.io/bbolt"
)

// The vote/log database plus snapshots are authoritative. Rebuild the local
// projection on every boot. Reapplying a prefix to a previous projection could
// otherwise incorrectly accept a CAS during replay.
type machine struct {
	db     *bbolt.DB
	lock   sync.RWMutex // hide partial snapshot restores, including from LocalStats
	failed chan struct{}
	stop   sync.Once
}

var (
	rows     = []byte("values")
	meta     = []byte("state")
	revision = []byte("revision")
)

func newMachine(dir string) (*machine, error) {
	path := filepath.Join(dir, "view.db")
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, ErrUnavailable
	}
	db, err := bbolt.Open(path, 0600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, ErrUnavailable
	}
	m := &machine{db: db, failed: make(chan struct{})}
	if m.reset(0) != nil {
		_ = db.Close()
		return nil, ErrUnavailable
	}
	return m, nil
}

func (m *machine) reset(index uint64) error {
	return m.db.Update(func(tx *bbolt.Tx) error {
		if tx.Bucket(rows) != nil {
			if err := tx.DeleteBucket(rows); err != nil {
				return err
			}
		}
		if _, err := tx.CreateBucket(rows); err != nil {
			return err
		}
		b, err := tx.CreateBucketIfNotExists(meta)
		if err != nil {
			return err
		}
		return b.Put(revision, binary.BigEndian.AppendUint64(nil, index))
	})
}

func (m *machine) broken() bool {
	select {
	case <-m.failed:
		return true
	default:
		return false
	}
}

// A committed log must never be silently skipped on disk failure. Shut down
// this member and require recovery from the durable log before serving again.
func (m *machine) fail() error {
	m.stop.Do(func() { close(m.failed) })
	return ErrUnavailable
}

// Encode the comparison digest instead of logging the old ciphertext twice.
// Frame: flags, key length, old digest, key, optional guard, next bytes.
// A guard adds a second key length, digest and key. Original unguarded
// commands retain their exact encoding and replay without a migration.
const (
	compare       = 1
	replace       = 2
	guarded       = 4
	indexed       = 8
	guardHeader   = 2 + sha256.Size
	commandHeader = 3 + sha256.Size
)

func encode(key string, old, next []byte) []byte {
	return encodeIf(key, old, next, "", nil)
}

// An indexed insert requires an absent key. Its otherwise unused old-value
// digest field holds the last applied command before the caller's scan.
func encodeAt(key string, next []byte, applied uint64) []byte {
	data := encode(key, nil, next)
	data[0] |= indexed
	binary.BigEndian.PutUint64(data[3:], applied)
	return data
}

func encodeIf(key string, old, next []byte, guard string, expected []byte) []byte {
	size := commandHeader + len(key) + len(next)
	if guard != "" {
		size += guardHeader + len(guard)
	}
	data := make([]byte, commandHeader, size)
	if old != nil {
		data[0] |= compare
		sum := sha256.Sum256(old)
		copy(data[3:], sum[:])
	}
	if next != nil {
		data[0] |= replace
	}
	binary.BigEndian.PutUint16(data[1:], uint16(len(key)))
	data = append(data, key...)
	if guard != "" {
		data[0] |= guarded
		data = binary.BigEndian.AppendUint16(data, uint16(len(guard)))
		sum := sha256.Sum256(expected)
		data = append(data, sum[:]...)
		data = append(data, guard...)
	}
	return append(data, next...)
}

func (m *machine) Apply(log *raft.Log) any {
	data := log.Data
	if m.broken() || len(data) < commandHeader || (data[0] > compare|replace|guarded && data[0] != indexed|replace) {
		return m.fail()
	}
	n := int(binary.BigEndian.Uint16(data[1:]))
	if n == 0 || n > MaxKey || len(data) < commandHeader+n {
		return m.fail()
	}
	k, v := data[commandHeader:commandHeader+n], data[commandHeader+n:]
	var guard []byte
	var sum [sha256.Size]byte
	if data[0]&guarded != 0 {
		if len(v) < guardHeader {
			return m.fail()
		}
		length := int(binary.BigEndian.Uint16(v))
		if length == 0 || length > MaxKey || len(v) < guardHeader+length {
			return m.fail()
		}
		sum = [sha256.Size]byte(v[2:guardHeader])
		guard, v = v[guardHeader:guardHeader+length], v[guardHeader+length:]
		if bytes.Equal(k, guard) {
			return m.fail()
		}
	}
	if len(v) > MaxValue || data[0]&replace == 0 && len(v) > 0 {
		return m.fail()
	}
	var conflict bool
	err := m.db.Update(func(tx *bbolt.Tx) error {
		state := tx.Bucket(meta)
		previous := binary.BigEndian.Uint64(state.Get(revision))
		if err := state.Put(revision, binary.BigEndian.AppendUint64(nil, log.Index)); err != nil {
			return err
		}
		if data[0]&indexed != 0 && previous != binary.BigEndian.Uint64(data[3:]) {
			conflict = true
			return nil
		}
		bucket := tx.Bucket(rows)
		if guard != nil {
			current := bucket.Get(guard)
			if current == nil || sha256.Sum256(current) != sum {
				conflict = true
				return nil
			}
		}
		have := bucket.Get(k)
		if (data[0]&compare != 0) != (have != nil) || have != nil && sha256.Sum256(have) != [32]byte(data[3:commandHeader]) {
			conflict = true
			return nil
		}
		if data[0]&replace == 0 {
			return bucket.Delete(k)
		}
		return bucket.Put(k, v)
	})
	if err != nil {
		return m.fail()
	}
	if conflict {
		return ErrConflict
	}
	return nil
}

func (m *machine) view(call func(*bbolt.Tx) error) error {
	m.lock.RLock()
	defer m.lock.RUnlock()
	if m.broken() {
		return ErrUnavailable
	}
	err := m.db.View(call)
	switch err {
	case nil, ErrLimit, ErrMissing, context.Canceled, context.DeadlineExceeded:
		return err
	default:
		return ErrUnavailable
	}
}

func (m *machine) get(key string) ([]byte, error) {
	var value []byte
	err := m.view(func(tx *bbolt.Tx) error {
		b := tx.Bucket(rows).Get([]byte(key))
		if b == nil {
			return ErrMissing
		}
		value = bytes.Clone(b)
		return nil
	})
	return value, err
}

// Each page is copied out of a short read transaction. No database lock
// spans application validation, another Raft operation or the next page.
func (m *machine) page(ctx context.Context, prefix, after string) ([]Entry, error) {
	const pageBytes = 2 << 20
	const pageRows = 512
	var out []Entry
	p := []byte(prefix)
	err := m.view(func(tx *bbolt.Tx) error {
		cursor := tx.Bucket(rows).Cursor()
		k, v := cursor.Seek([]byte(max(prefix, after)))
		if after != "" && bytes.Equal(k, []byte(after)) {
			k, v = cursor.Next()
		}
		size := 0
		for ; k != nil && bytes.HasPrefix(k, p); k, v = cursor.Next() {
			if err := ctx.Err(); err != nil {
				return err
			}
			size += len(k) + len(v)
			if size > pageBytes || len(out) == pageRows {
				break
			}
			out = append(out, Entry{Key: string(k), Value: bytes.Clone(v)})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (m *machine) keys(ctx context.Context, prefix string, limit int, strict bool) ([]string, error) {
	var keys []string
	p := []byte(prefix)
	err := m.view(func(tx *bbolt.Tx) error {
		c := tx.Bucket(rows).Cursor()
		for k, _ := c.Seek(p); k != nil && bytes.HasPrefix(k, p); k, _ = c.Next() {
			if err := ctx.Err(); err != nil {
				return err
			}
			if len(keys) == limit {
				if strict {
					return ErrLimit
				}
				break
			}
			keys = append(keys, string(k))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return keys, nil
}

func (m *machine) applied() (uint64, error) {
	var index uint64
	err := m.view(func(tx *bbolt.Tx) error {
		index = binary.BigEndian.Uint64(tx.Bucket(meta).Get(revision))
		return nil
	})
	return index, err
}

func (m *machine) stats() (count int, index uint64, err error) {
	err = m.view(func(tx *bbolt.Tx) error {
		count = tx.Bucket(rows).Stats().KeyN
		index = binary.BigEndian.Uint64(tx.Bucket(meta).Get(revision))
		return nil
	})
	return
}
