package rpc

import (
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	v1 "bunker.local/node/internal/rpc/controlv1"
)

// Source names are part of the template contract. A caller never supplies
// filenames, permissions or file contents.
var projectSources = map[string]string{
	"c": "agent.c", "rust": "agent.rs", "typescript": "agent.ts",
	"javascript": "agent.js", "python": "agent.py", "go": "agent.go",
}

func ProjectSource(language string) string { return projectSources[language] }

func selectedPath(path string) bool {
	return path != "/" && filepath.IsAbs(path) && path == filepath.Clean(path) &&
		len(path) < maxAgentBuildPath && utf8.ValidString(path) && strings.IndexFunc(path, unicode.IsControl) < 0
}

func CheckProjectRequest(q *v1.CreateProjectRequest) error {
	if q == nil || !validControlProof(q.Header) ||
		!ValidAgentName(q.Name) || ProjectSource(q.Language) == "" ||
		!selectedPath(q.Parent) || len(q.Parent)+1+len(q.Name)+len("/bunker.json") >= maxAgentBuildPath {
		return ErrControl
	}
	return nil
}

func CheckProjectReply(r *v1.CreateProjectReply) error {
	if r != nil && selectedPath(r.Directory) && filepath.Dir(r.Directory) != "/" &&
		ValidAgentName(filepath.Base(r.Directory)) && len(r.Directory)+len("/bunker.json") < maxAgentBuildPath {
		for _, name := range projectSources {
			if name == r.Source {
				return nil
			}
		}
	}
	return ErrControl
}
