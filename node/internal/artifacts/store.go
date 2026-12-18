// Package artifacts stores public objects in a dedicated directory beneath
// a locked profile. Content integrity never establishes release authority.
package artifacts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

const (
	// ChunkSize is the most one transfer carries.
	ChunkSize = 16 << 10
	MaxSize   = 64 << 20
	// MaxPieces bounds the hashes a signed record needs for one object.
	MaxPieces = 128

	// Bound directory scanning and the in-memory index even for tiny objects.
	maxObjects = 65536
)

var (
	ErrInvalid  = errors.New("invalid object request")
	ErrCorrupt  = errors.New("object integrity check failed")
	ErrUnsafe   = errors.New("unsafe object store")
	ErrQuota    = errors.New("object store quota exhausted")
	ErrNotFound = errors.New("object unavailable")
	ErrClosed   = errors.New("object store closed")
	ErrBusy     = errors.New("object store operation in progress")
)

// Store owns the locked directory descriptor. File operations use this
// descriptor exclusively. Close cancels pending callbacks and prevents any
// further writes by an old Store, even after the profile is reopened.
type Store struct {
	mu          sync.Mutex
	root        *os.File
	path        string
	objects     map[[32]byte]*object
	quota, used uint64
	lifetime    context.Context
	stop        context.CancelFunc
	closeErr    error
}

type object struct {
	file                  identity
	exists, partial, busy bool
	charge                uint32
}

// Open requires a pre-existing, private, owner-only directory. The byte
// quota includes partial files. No directory is created, repaired or evicted.
func Open(ctx context.Context, dir string, quota uint64) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if quota == 0 {
		return nil, ErrQuota
	}
	root, err := openDirectory(ctx, dir)
	if err != nil {
		return nil, err
	}
	s := &Store{root: root, path: dir, objects: make(map[[32]byte]*object), quota: quota}
	if err := s.scan(ctx); err != nil {
		_ = root.Close()
		return nil, err
	}
	s.lifetime, s.stop = context.WithCancel(context.Background())
	return s, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.root != nil {
		s.stop()
		s.closeErr = s.root.Close()
		s.root = nil
	}
	return s.closeErr
}

// PieceSize is the span one committed hash covers. It is one transfer chunk
// for objects of up to 2 MiB and doubles until MaxPieces hashes are enough.
func PieceSize(size uint32) int {
	piece := ChunkSize
	for (int(size)+piece-1)/piece > MaxPieces {
		piece *= 2
	}
	return piece
}

// Pieces is how many hashes commit to an object of this size.
func Pieces(size uint32) int {
	return (int(size) + PieceSize(size) - 1) / PieceSize(size)
}

func valid(digest [32]byte, size uint32) bool {
	return digest != ([32]byte{}) && size > 0 && size <= MaxSize
}

// Read checks the length and digest of committed bytes on every call.
// The caller is responsible for current release authorization.
func (s *Store) Read(ctx context.Context, digest [32]byte, size uint32) ([]byte, error) {
	return s.read(ctx, digest, size, false)
}

// ReadRetained checks a committed object, syncs its file and directory and
// confirms that the configured restart path still names the locked store.
func (s *Store) ReadRetained(ctx context.Context, digest [32]byte, size uint32) ([]byte, error) {
	return s.read(ctx, digest, size, true)
}

func (s *Store) read(ctx context.Context, digest [32]byte, size uint32, durable bool) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !valid(digest, size) {
		return nil, ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(ctx); err != nil {
		return nil, err
	}
	obj := s.objects[digest]
	if obj == nil || obj.partial {
		return nil, ErrNotFound
	}
	data, err := s.readFile(digest, obj, durable)
	if err != nil {
		return nil, err
	}
	if len(data) != int(size) || sha256.Sum256(data) != digest {
		return nil, ErrCorrupt
	}
	if durable {
		if err := s.root.Sync(); err != nil {
			return nil, fmt.Errorf("sync retained directory: %w", err)
		}
		if err := s.confirm(digest, obj, len(data)); err != nil {
			return nil, err
		}
		if err := s.confirmDirectory(ctx); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}

// Fetch consumes a trusted descriptor with one hash for each piece. The
// callback returns a whole piece. It rehashes durable partial bytes
// before reusing them and always requires a successful full-object check.
// Both callbacks are synchronous, run outside locks and must honor context
// cancellation. A competing fetch of this same digest returns ErrBusy.
func (s *Store) Fetch(parent context.Context, digest [32]byte, size uint32, chunks [][32]byte, fetch func(context.Context, uint32) ([]byte, error), check func(context.Context, []byte) error) ([]byte, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if !valid(digest, size) || fetch == nil || check == nil || len(chunks) != Pieces(size) {
		return nil, ErrInvalid
	}
	pins := append([][32]byte(nil), chunks...)
	for _, h := range pins {
		if h == ([32]byte{}) {
			return nil, ErrInvalid
		}
	}
	// Large objects arrive at the provider's traffic limit.
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute+time.Duration(size>>20)*4*time.Second)
	defer cancel()
	piece := PieceSize(size)
	obj, prior, err := s.begin(ctx, digest, size)
	if err != nil {
		return nil, err
	}
	defer s.finish(digest, obj)
	stop := context.AfterFunc(s.lifetime, cancel)
	defer stop()

	data := make([]byte, size)
	copy(data, prior)
	for i, pin := range pins {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		start := i * piece
		end := min(start+piece, len(data))
		dst := data[start:end]
		if end <= len(prior) && sha256.Sum256(dst) == pin {
			continue
		}
		if !obj.partial {
			return nil, ErrCorrupt
		}
		part, err := fetch(ctx, uint32(i))
		if err != nil {
			return nil, fmt.Errorf("fetch chunk %d: %w", i, err)
		}
		if len(part) != len(dst) {
			return nil, ErrCorrupt
		}
		copy(dst, part)
		if sha256.Sum256(dst) != pin {
			return nil, ErrCorrupt
		}
		if err := s.stage(ctx, digest, obj, size, start, dst); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if sha256.Sum256(data) != digest {
		return nil, ErrCorrupt
	}
	// Trim trailing corruption before validation. Publication itself never
	// rewrites the staged bytes, even if a callback alters the file.
	if len(prior) > len(data) {
		if err := s.stage(ctx, digest, obj, size, 0, nil); err != nil {
			return nil, err
		}
	}
	checked := bytes.Clone(data)
	if err := check(ctx, checked); err != nil {
		return nil, fmt.Errorf("validate object: %w", err)
	}
	if sha256.Sum256(checked) != digest || !bytes.Equal(checked, data) {
		return nil, ErrCorrupt
	}
	if err := s.publish(ctx, digest, obj, data); err != nil {
		return nil, err
	}
	return data, nil
}

func (s *Store) ready(ctx context.Context) error {
	if s.root == nil {
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return checkDirectory(s.root)
}

// Reserve the full expected length before calling remote code. A failed
// fetch that delivered no valid chunk creates no persistent allocation.
func (s *Store) begin(ctx context.Context, digest [32]byte, size uint32) (*object, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(ctx); err != nil {
		return nil, nil, err
	}
	obj := s.objects[digest]
	var prior []byte
	var damaged bool
	if obj == nil {
		if len(s.objects) >= maxObjects {
			return nil, nil, ErrQuota
		}
		if err := s.absent(digest, false); err != nil {
			return nil, nil, err
		}
		if err := s.absent(digest, true); err != nil {
			return nil, nil, err
		}
		obj = &object{partial: true}
	} else {
		if obj.busy {
			return nil, nil, ErrBusy
		}
		var err error
		prior, err = s.readFile(digest, obj, false)
		if err != nil {
			return nil, nil, err
		}
		if !obj.partial {
			damaged = sha256.Sum256(prior) != digest
			if !damaged && len(prior) != int(size) {
				return nil, nil, ErrCorrupt
			}
		}
	}
	charge := max(size, uint32(len(prior)))
	other := s.used - uint64(obj.charge)
	if uint64(charge) > s.quota-other {
		return nil, nil, ErrQuota
	}
	// A damaged committed object is no longer readable. Move it back into
	// staging first so matching chunks survive repair without double charging.
	if damaged {
		if err := s.move(digest, obj); err != nil {
			return nil, nil, err
		}
	}
	s.used = other + uint64(charge)
	obj.charge = charge
	obj.busy = true
	s.objects[digest] = obj
	return obj, prior, nil
}

func (s *Store) finish(digest [32]byte, obj *object) {
	s.mu.Lock()
	defer s.mu.Unlock()
	obj.busy = false
	if !obj.exists {
		s.used -= uint64(obj.charge)
		delete(s.objects, digest)
	} else if obj.partial && s.root != nil {
		// A failed retry may have reserved more than was actually staged.
		st, err := s.fileInfo(filename(digest, true))
		if err == nil && identify(&st) == obj.file && st.Size < int64(obj.charge) {
			s.used -= uint64(obj.charge) - uint64(st.Size)
			obj.charge = uint32(st.Size)
		}
	}
}

// Re-read from the pinned file after the callback. A successful callback on
// one buffer cannot authorize a different object installed during validation.
func (s *Store) publish(ctx context.Context, digest [32]byte, obj *object, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(ctx); err != nil {
		return err
	}
	stored, err := s.readFile(digest, obj, obj.partial)
	if err != nil {
		return err
	}
	if sha256.Sum256(stored) != digest || !bytes.Equal(stored, data) {
		return ErrCorrupt
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if obj.partial {
		if err := s.move(digest, obj); err != nil {
			return err
		}
	}
	s.used = s.used - uint64(obj.charge) + uint64(len(data))
	obj.charge = uint32(len(data))
	return nil
}
