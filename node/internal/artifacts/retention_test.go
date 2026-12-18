package artifacts

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func denyRetention(t *testing.T, s *Store, p sample, want error) {
	t.Helper()
	got, err := s.ReadRetained(t.Context(), p.digest, p.size)
	requireError(t, err, want)
	if got != nil {
		t.Fatal("returned bytes for refused retention claim")
	}
}

func TestRetentionRequiresOriginalDirectory(t *testing.T) {
	for _, action := range []string{"missing", "replacement", "parent-replacement", "parent-symlink", "unsafe-parent"} {
		t.Run(action, func(t *testing.T) {
			parent := privateDir(t)
			dir := filepath.Join(parent, "objects")
			must(t, os.Mkdir(dir, 0o700))
			p := fixture(ChunkSize + 1)
			s := openStore(t, dir, MaxSize)
			_, err := p.get(t.Context(), s)
			must(t, err)
			got, err := s.ReadRetained(t.Context(), p.digest, p.size)
			expectBytes(t, got, err, p)
			_, err = Open(t.Context(), dir, MaxSize)
			requireError(t, err, ErrBusy)

			// The original directory and file remain intact and open. A
			// successful read through that descriptor alone is insufficient.
			switch action {
			case "missing":
				must(t, os.Rename(dir, dir+".old"))
			case "replacement":
				must(t, os.Rename(dir, dir+".old"))
				must(t, os.Mkdir(dir, 0o700))
			case "parent-replacement":
				must(t, os.Rename(parent, parent+".old"))
				must(t, os.MkdirAll(dir, 0o700))
			case "parent-symlink":
				must(t, os.Rename(parent, parent+".old"))
				must(t, os.Symlink(parent+".old", parent))
			case "unsafe-parent":
				must(t, os.Chmod(parent, 0o720))
			}
			denyRetention(t, s, p, ErrUnsafe)
			must(t, s.Close())
			if action == "replacement" || action == "parent-replacement" {
				reopened := openStore(t, dir, MaxSize)
				denyRetention(t, reopened, p, ErrNotFound)
			}
		})
	}
}

func TestRetentionAfterReopen(t *testing.T) {
	dir := privateDir(t)
	p := fixture(ChunkSize + 1)
	s := openStore(t, dir, MaxSize)
	_, err := p.get(t.Context(), s)
	must(t, err)
	must(t, s.Close())
	denyRetention(t, s, p, ErrClosed)
	s = openStore(t, dir, MaxSize)
	got, err := s.ReadRetained(t.Context(), p.digest, p.size)
	expectBytes(t, got, err, p)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = s.ReadRetained(ctx, p.digest, p.size)
	requireError(t, err, context.Canceled)
	changeByte(t, filepath.Join(dir, filename(p.digest, false)), 0)
	denyRetention(t, s, p, ErrCorrupt)
}
