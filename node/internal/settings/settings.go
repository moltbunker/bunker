// Package settings defines the v1 node configuration. Limits are local ceilings.
// No setting grants the right to run a task or make an external request.
package settings

import (
	"errors"
	"io"

	"github.com/pelletier/go-toml/v2"
)

const MaxBytes = 16 << 10

type Node struct {
	Version uint32 `toml:"version"`
	Limits  Limits `toml:"limits"`
}
type Limits struct {
	MaxJobs               uint32 `toml:"max_jobs"`
	MemoryBytes           uint64 `toml:"memory_bytes"`
	StorageBytes          uint64 `toml:"storage_bytes"`
	TrafficBytesPerSecond uint64 `toml:"traffic_bytes_per_second"`
	ShutdownMS            uint32 `toml:"shutdown_ms"`
}

var ErrInvalid = errors.New("invalid or unsupported node settings")

// Defaults reserve no provider capacity. Zero jobs, storage, memory or traffic
// disables that resource. Shutdown must always have a finite positive deadline.
func Defaults() Node {
	return Node{Version: 1, Limits: Limits{ShutdownMS: 5000}}
}

func Read(r io.Reader) (Node, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil || len(raw) > MaxBytes {
		return Node{}, ErrInvalid
	}
	// Decode exact case-sensitive names before any defaults. TOML struct
	// binding otherwise accepts case variants of the same key.
	var doc map[string]any
	if toml.Unmarshal(raw, &doc) != nil || doc["version"] != int64(1) {
		return Node{}, ErrInvalid
	}
	for key := range doc {
		if key != "version" && key != "limits" {
			return Node{}, ErrInvalid
		}
	}
	if table, ok := doc["limits"]; ok {
		fields, ok := table.(map[string]any)
		if !ok {
			return Node{}, ErrInvalid
		}
		for key, val := range fields {
			switch key {
			case "max_jobs", "memory_bytes", "storage_bytes", "traffic_bytes_per_second", "shutdown_ms":
			default:
				return Node{}, ErrInvalid
			}
			if n, ok := val.(int64); !ok || n < 0 {
				return Node{}, ErrInvalid
			}
		}
	}
	node := Defaults()
	if toml.Unmarshal(raw, &node) != nil {
		return Node{}, ErrInvalid
	}
	l := node.Limits
	if l.MaxJobs > 256 || l.MemoryBytes > 1<<40 || l.StorageBytes > 1<<50 || l.TrafficBytesPerSecond > 1<<40 || l.ShutdownMS < 100 || l.ShutdownMS > 30000 {
		return Node{}, ErrInvalid
	}
	return node, nil
}
