package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"

	"bunker.local/node/internal/settlement"
)

func TestLocalCheckerKeys(t *testing.T) {
	const manifest = "/lab/evm.json"
	var pins []string
	for range 3 {
		pub, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		pins = append(pins, hex.EncodeToString(pub))
	}
	for _, path := range []string{"", manifest} {
		if keys, err := localCheckerKeys(path, nil); err != nil || len(keys) != 0 {
			t.Fatal("implicit watcher grant", err)
		}
	}
	keys, err := localCheckerKeys(manifest, pins)
	if err != nil || len(keys) != 3 {
		t.Fatal("valid checker set refused", err)
	}
	for i, key := range keys {
		if hex.EncodeToString(key[:]) != pins[i] {
			t.Fatal("checker identity or order changed")
		}
	}
	for _, bad := range []struct {
		path string
		pins []string
	}{
		{"", pins},
		{manifest, pins[:1]},
		{manifest, pins[:2]},
		{manifest, append(pins, pins[0])},
		{manifest, []string{pins[0], pins[0], pins[1]}},
		{manifest, []string{pins[0], pins[1], "invalid"}},
		{manifest, []string{pins[0], pins[1], "0100000000000000000000000000000000000000000000000000000000000000"}},
	} {
		if keys, err := localCheckerKeys(bad.path, bad.pins); !errors.Is(err, settlement.ErrState) || len(keys) != 0 {
			t.Fatal("accepted invalid checker grants")
		}
	}
}
