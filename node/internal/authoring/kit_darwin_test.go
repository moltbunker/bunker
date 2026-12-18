//go:build darwin && arm64 && cgo && builder_vm

package authoring

import (
	"encoding/json"
	"strings"
	"testing"

	"bunker.local/node/internal/wasmapp"
)

func TestReceiptPinsIndependentOfClientFiles(t *testing.T) {
	pin := strings.Repeat("1", 64)
	kit := Kit{Pins: strings.Join([]string{pin, pin, pin, pin, pin}, ".")}
	recipe, ok := kit.recipeFor("c")
	if !ok {
		t.Fatal("missing C recipe")
	}
	record := wasmapp.Receipt{Profile: recipe.profile, Source: pin, Image: recipe.image, Kit: recipe.kit, Route: "upper", Input: pin, Expected: pin, Core: pin, Component: pin, Builds: 2}
	raw, _ := json.Marshal(record)
	if _, err := kit.CheckPins(raw); err != nil {
		t.Fatal(err)
	}
	if _, err := kit.ParseReceipt(raw); err == nil {
		t.Fatal("server trusted a missing compiler kit")
	}
	for _, field := range []*string{&record.Kit, &record.Image, &record.Profile} {
		original := *field
		*field = strings.Repeat("2", 64)
		raw, _ = json.Marshal(record)
		if _, err := kit.CheckPins(raw); err == nil {
			t.Fatal("accepted changed receipt")
		}
		*field = original
	}
}
