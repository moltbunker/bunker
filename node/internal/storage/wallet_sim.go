package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// Only a dedicated, exclusively locked fixture profile gets this table.
// Ordinary profiles never migrate or initialize wallet state.
const simulationMarker = "wallet-simulation.v1"

type WalletSimulation struct{ *Store }

func OpenWalletSimulation(ctx context.Context, dir string, create bool) (*WalletSimulation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, ErrUnsafe
	}
	if _, err := checkPath(dir, true); err != nil {
		return nil, err
	}
	mark := sha256.Sum256([]byte("wallet-simulation.v1\x00" + dir))
	if create {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 0 {
			return nil, ErrState
		}
		if err := writeKept(dir, simulationMarker, 32, mark[:]); err != nil {
			return nil, err
		}
	} else {
		got, err := readKept(dir, simulationMarker, 32)
		if err != nil || !bytes.Equal(got, mark[:]) || requireExistingDB(ctx, dir) != nil {
			return nil, ErrState
		}
	}
	db, err := connectProfile(ctx, dir, schema, true)
	if err != nil {
		return nil, err
	}
	if create {
		if _, err := db.ExecContext(ctx, `CREATE TABLE simulated_wallet (
			revision INTEGER PRIMARY KEY CHECK(revision BETWEEN 1 AND 2048),
			event BLOB NOT NULL CHECK(length(event) BETWEEN 1 AND 2048),
			checksum BLOB NOT NULL CHECK(length(checksum)=32)
		) STRICT`); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	s, err := beginStore(ctx, dir, db)
	if err != nil {
		return nil, err
	}
	return &WalletSimulation{s}, nil
}

func ordinaryProfile(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, simulationMarker))
	return errors.Is(err, fs.ErrNotExist)
}

// Append one complete transition atomically. A lost acknowledgement must
// never overwrite a later revision or allow a second charge.
func (s *WalletSimulation) Append(ctx context.Context, revision uint64, event []byte) error {
	sum := sha256.Sum256(event)
	_, err := s.db.ExecContext(ctx, "INSERT INTO simulated_wallet VALUES(?, ?, ?)", revision, event, sum[:])
	return err
}

func (s *WalletSimulation) Replay(ctx context.Context, apply func([]byte) error) error {
	rows, err := s.db.QueryContext(ctx, "SELECT revision,event,checksum FROM simulated_wallet ORDER BY revision")
	if err != nil {
		return err
	}
	defer rows.Close()
	for want := 1; rows.Next(); want++ {
		var n int
		var event, checksum []byte
		if err := rows.Scan(&n, &event, &checksum); err != nil || n != want || n > 2048 || len(event) > 2048 {
			return ErrState
		}
		sum := sha256.Sum256(event)
		if !bytes.Equal(checksum, sum[:]) || apply(event) != nil {
			return ErrState
		}
	}
	return rows.Err()
}
