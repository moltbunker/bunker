package artifacts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
)

// A piece is one transfer up to 2 MiB and doubles until MaxPieces hashes
// cover the object. Every object up to MaxSize keeps within MaxPieces.
func TestPieceBoundaries(t *testing.T) {
	for _, tc := range []struct {
		size          uint32
		piece, pieces int
	}{
		{1, ChunkSize, 1},
		{ChunkSize, ChunkSize, 1},
		{ChunkSize + 1, ChunkSize, 2},
		{2 << 20, ChunkSize, 128},
		{2<<20 + 1, 32 << 10, 65},
		{4 << 20, 32 << 10, 128},
		{4<<20 + 1, 64 << 10, 65},
		{MaxSize - 1, 512 << 10, 128},
		{MaxSize, 512 << 10, 128},
	} {
		if PieceSize(tc.size) != tc.piece || Pieces(tc.size) != tc.pieces {
			t.Errorf("size %d: piece %d of %d, want %d of %d", tc.size, PieceSize(tc.size), Pieces(tc.size), tc.piece, tc.pieces)
		}
	}
	for size := uint32(ChunkSize); size <= MaxSize; size *= 2 {
		for _, n := range []uint32{size - 1, size, size + 1} {
			piece, pieces := PieceSize(n), Pieces(n)
			if n > MaxSize {
				continue
			}
			if pieces > MaxPieces || piece*pieces < int(n) || piece*(pieces-1) >= int(n) || piece%ChunkSize != 0 {
				t.Errorf("size %d: %d pieces of %d bytes", n, pieces, piece)
			}
		}
	}
}

// One byte over the limit is refused before any peer is asked, even with a
// matching number of nonzero hashes.
func TestOversizeObjectRefused(t *testing.T) {
	s := openStore(t, privateDir(t), MaxSize+1)
	pins := make([][32]byte, Pieces(MaxSize+1))
	for i := range pins {
		pins[i] = [32]byte{1}
	}
	_, err := s.Fetch(t.Context(), [32]byte{1}, MaxSize+1, pins, func(context.Context, uint32) ([]byte, error) {
		t.Fatal("asked a peer for an oversize object")
		return nil, nil
	}, func(context.Context, []byte) error { return nil })
	requireError(t, err, ErrInvalid)
	noObject(t, s, sample{digest: [32]byte{1}, size: MaxSize + 1}, ErrInvalid)
}

// A multi-megabyte object arrives in large pieces. A single transfer or a
// changed byte never counts as a piece. After a failure, a retry asks only
// for what is missing. An object larger than the store's quota is refused.
func TestLargePieceFetchAndResume(t *testing.T) {
	ctx := t.Context()
	p := fixture(5<<20 + 123)
	piece := PieceSize(p.size)
	if piece != 64<<10 || len(p.pins) != 81 {
		t.Fatalf("unexpected layout: %d pieces of %d", len(p.pins), piece)
	}
	dir := privateDir(t)
	s := openStore(t, dir, uint64(p.size))

	short := func(ctx context.Context, i uint32) ([]byte, error) {
		b, err := p.chunk(ctx, i)
		return b[:ChunkSize], err
	}
	_, err := s.Fetch(ctx, p.digest, p.size, p.pins, short, p.check)
	requireError(t, err, ErrCorrupt)
	noObject(t, s, p, ErrNotFound)

	const bad = 7
	var fetched []uint32
	_, err = s.Fetch(ctx, p.digest, p.size, p.pins, func(ctx context.Context, i uint32) ([]byte, error) {
		fetched = append(fetched, i)
		b, err := p.chunk(ctx, i)
		if i == bad {
			b = bytes.Clone(b)
			b[len(b)-1] ^= 1
		}
		return b, err
	}, p.check)
	requireError(t, err, ErrCorrupt)
	if !slices.Equal(fetched, []uint32{0, 1, 2, 3, 4, 5, 6, bad}) {
		t.Fatalf("fetched %v", fetched)
	}
	noObject(t, s, p, ErrNotFound)

	// Close and reopen: the good pieces survive on disk and are rehashed.
	must(t, s.Close())
	s = openStore(t, dir, uint64(p.size))
	fetched = nil
	got, err := s.Fetch(ctx, p.digest, p.size, p.pins, func(ctx context.Context, i uint32) ([]byte, error) {
		fetched = append(fetched, i)
		return p.chunk(ctx, i)
	}, p.check)
	expectBytes(t, got, err, p)
	if len(fetched) != len(p.pins)-bad || fetched[0] != bad || fetched[len(fetched)-1] != uint32(len(p.pins)-1) {
		t.Fatalf("resume fetched %d pieces from %v", len(fetched), fetched[:1])
	}
	got, err = s.Read(ctx, p.digest, p.size)
	expectBytes(t, got, err, p)

	small := openStore(t, privateDir(t), uint64(p.size)-1)
	_, err = small.Fetch(ctx, p.digest, p.size, p.pins, func(context.Context, uint32) ([]byte, error) {
		return nil, errors.New("asked a peer beyond the quota")
	}, p.check)
	requireError(t, err, ErrQuota)

	// A pin per transfer is the wrong layout for a large object.
	var transfers [][32]byte
	for i := 0; i < len(p.data); i += ChunkSize {
		transfers = append(transfers, sha256.Sum256(p.data[i:min(i+ChunkSize, len(p.data))]))
	}
	_, err = openStore(t, privateDir(t), uint64(p.size)).Fetch(ctx, p.digest, p.size, transfers, noFetch, p.check)
	requireError(t, err, ErrInvalid)
}
