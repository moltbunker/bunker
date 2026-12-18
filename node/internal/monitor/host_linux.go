package monitor

import (
	"context"
	"golang.org/x/sys/unix"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	activeClock  = unix.CLOCK_MONOTONIC
	elapsedClock = unix.CLOCK_BOOTTIME
)

func read(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || len(b) > 16384 {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}
func onBattery(ctx context.Context) (bool, bool) {
	return onBatteryIn(ctx, "/sys/class/power_supply")
}

func onBatteryIn(ctx context.Context, devices string) (bool, bool) {
	dir, err := os.Open(devices)
	if err != nil {
		return false, false
	}
	defer dir.Close()
	items, err := dir.ReadDir(65)
	if err != nil && err != io.EOF || len(items) > 64 {
		return false, false
	}
	battery, online := false, false
	for _, item := range items {
		if ctx.Err() != nil {
			return false, false
		}
		root := filepath.Join(devices, item.Name())
		kind, ok := read(filepath.Join(root, "type"))
		if !ok {
			return false, false
		}
		// A wireless mouse or keyboard reports its own battery, with the
		// scope "Device". It powers that device and not this computer.
		if scope, _ := read(filepath.Join(root, "scope")); scope == "Device" {
			continue
		}
		switch kind {
		case "Battery", "UPS":
			battery = true
			state, known := read(filepath.Join(root, "status"))
			if !known {
				return false, false
			}
			if state == "Discharging" {
				return true, true
			}
			if state == "Charging" {
				online = true
			}
		case "Mains", "USB", "USB_C", "USB_PD":
			state, known := read(filepath.Join(root, "online"))
			if !known || state != "0" && state != "1" {
				return false, false
			}
			online = online || state == "1"
		default:
			return false, false
		}
	}
	// A host exposing no battery is treated as stationary. Incomplete
	// readings on a laptop without confirmed external power pause admission.
	return battery && !online, true
}
func availableMemory(ctx context.Context) (uint64, bool) {
	text, ok := read("/proc/meminfo")
	if !ok || ctx.Err() != nil {
		return 0, false
	}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[0] != "MemAvailable:" || fields[2] != "kB" {
			continue
		}
		n, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || n > math.MaxUint64/1024 {
			return 0, false
		}
		return n * 1024, true
	}
	return 0, false
}
