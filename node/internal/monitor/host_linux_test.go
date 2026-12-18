package monitor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBatteryScope(t *testing.T) {
	supply := func(dir, name string, files map[string]string) {
		t.Helper()
		root := filepath.Join(dir, name)
		if err := os.Mkdir(root, 0700); err != nil {
			t.Fatal(err)
		}
		for file, text := range files {
			if err := os.WriteFile(filepath.Join(root, file), []byte(text+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	mouse := map[string]string{"type": "Battery", "status": "Unknown", "scope": "Device"}
	own := map[string]string{"type": "Battery", "status": "Discharging", "scope": "System"}
	for name, c := range map[string]struct {
		supplies map[string]map[string]string
		battery  bool
	}{
		"a desktop with a wireless mouse":           {map[string]map[string]string{"hidpp_battery_0": mouse}, false},
		"a laptop on battery with a wireless mouse": {map[string]map[string]string{"hidpp_battery_0": mouse, "BAT0": own}, true},
		"a laptop on battery that names no scope":   {map[string]map[string]string{"BAT0": {"type": "Battery", "status": "Discharging"}}, true},
		"a laptop on mains":                         {map[string]map[string]string{"BAT0": {"type": "Battery", "status": "Full"}, "AC": {"type": "Mains", "online": "1"}}, false},
	} {
		dir := t.TempDir()
		for supplyName, files := range c.supplies {
			supply(dir, supplyName, files)
		}
		if battery, ok := onBatteryIn(t.Context(), dir); !ok || battery != c.battery {
			t.Fatal(name, battery, ok)
		}
	}
}
