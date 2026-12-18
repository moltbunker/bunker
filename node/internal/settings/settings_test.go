package settings

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestRead(t *testing.T) {
	f, err := os.Open("../../../tests/fixtures/node.toml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cfg, err := Read(f)
	if err != nil || cfg.Limits != (Limits{2, 268435456, 1073741824, 1048576, 5000}) {
		t.Fatal(cfg, err)
	}
	for _, doc := range []string{"version=1", "version=1\n[limits]\nmax_jobs=0"} {
		got, err := Read(strings.NewReader(doc))
		if err != nil || got != Defaults() {
			t.Fatal(got, err)
		}
	}
}
func TestReject(t *testing.T) {
	for _, doc := range []string{"", "version=2", "version=1\nVERSION=1", "version=1\nversion=1", "version=1\nunknown=0", "version=1\nlimits=0", "version=1\n[limits]\nnot_a_key=0", strings.Repeat(" ", MaxBytes) + "version=1"} {
		if _, err := Read(strings.NewReader(doc)); !errors.Is(err, ErrInvalid) {
			t.Error("accepted invalid settings")
		}
	}
	for _, line := range []string{"max_jobs=1\nmax_jobs=2", "MAX_JOBS=8", "max_jobs=4294967296", "memory_bytes=-1", "storage_bytes=1.5", "shutdown_ms=0", "traffic_bytes_per_second='0'", "shutdown_ms=30001", "storage_bytes=18446744073709551616"} {
		if _, err := Read(strings.NewReader("version=1\n[limits]\n" + line)); !errors.Is(err, ErrInvalid) {
			t.Error(line)
		}
	}
}
