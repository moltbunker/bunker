// Package projects creates a complete editable starter from a reviewed SDK
// example. The caller chooses a destination and language, never a file body.
package projects

import "errors"

const ManifestFile = "bunker.json"

type Manifest struct {
	Name     string `json:"name"`
	Language string `json:"language"`
	Source   string `json:"source"`
	Test     Test   `json:"test"`
}

type Test struct {
	Route string `json:"route"`
	Input string `json:"input"`
	Reply string `json:"reply"`
}

var (
	ErrDestination = errors.New("cannot use that project folder")
	ErrExists      = errors.New("project destination exists")
	ErrChanged     = errors.New("cannot confirm the original project folder")
)
