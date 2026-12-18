//go:build darwin && arm64 && cgo && builder_vm

package main

import "bunker.local/node/internal/authoring"

var macRustImage, macTSImage, macJSImage, macPythonImage, macGoImage string

func installedKit() authoring.Kit {
	return authoring.Kit{Pins: macWasmPins, Rust: macRustImage, TS: macTSImage, JS: macJSImage, Python: macPythonImage, Go: macGoImage, ReviewKit: macReviewKit, ReviewImage: macReviewImage}
}

func profileLanguage(profile string) string { return authoring.Language(profile) }
