package vmimage

import (
	"bytes"
	"unicode/utf8"
)

// CompactImageLimit caps the single, prepacked compiler root before allocation.
const CompactImageLimit = 160 << 20

func CompactRecipe(language string) bool {
	return language == "javascript" || language == "python" || language == "go"
}

// RecipeImageLimit is shared by capability discovery and both VM boots.
func RecipeImageLimit(language string) int64 {
	switch {
	case CompactRecipe(language):
		return CompactImageLimit
	case language == "rust" || language == "typescript":
		return 224 << 20
	case language == "c":
		return 96 << 20
	default:
		return 0
	}
}

// PortableSource encodes data only. Author bytes never select a path,
// argument, header or executable in the builder image.
func PortableSource(data []byte) ([]byte, error) {
	return PortableRecipeSource(data, "c")
}

// PortableRecipeSource only accepts fixed names installed in the corresponding compiler image.
func PortableRecipeSource(data []byte, language string) ([]byte, error) {
	name := map[string]string{"c": "agent.c", "rust": "agent.rs", "typescript": "agent.ts",
		"javascript": "agent.js", "python": "agent.py", "go": "agent.go"}[language]
	if name == "" || len(data) == 0 || len(data) > 64<<10 || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, errPayload
	}
	source := entry{name, fileMode, data}
	end := entry{name: "TRAILER!!!"}
	payload := make([]byte, 0, source.size()+end.size())
	return end.appendTo(source.appendTo(payload, 1), 2), nil
}
