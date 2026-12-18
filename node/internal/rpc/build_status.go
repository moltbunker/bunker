package rpc

import (
	"path/filepath"
	"regexp"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
)

var buildFolder = regexp.MustCompile("^build-[a-f0-9]{12}$")

func CheckBuildStatusRequest(q *v1.BuildStatusRequest) error {
	if q == nil || !validControlProof(q.Header) || (q.OperationId == "") == (q.Directory == "") ||
		q.OperationId != "" && (len(q.OperationId) > 128 || !identifier.MatchString(q.OperationId)) ||
		q.Directory != "" && !selectedPath(q.Directory) {
		return ErrControl
	}
	return nil
}

func CheckBuildStatus(r *v1.BuildStatus) error {
	if r == nil || r.Generation == 0 || len(r.RequestId) > 128 || !identifier.MatchString(r.RequestId) ||
		len(r.OperationId) > 128 || !identifier.MatchString(r.OperationId) ||
		r.Kind != "source" && r.Kind != "project" && r.Kind != "repository" {
		return ErrControl
	}
	// A repository has no checkout directory until a commit is pinned.
	if r.Kind == "repository" && r.State != "built" {
		if r.Directory != "" {
			return ErrControl
		}
	} else if !selectedPath(r.Directory) {
		return ErrControl
	}
	switch r.State {
	case "built":
		if !selectedPath(r.Output) || r.ComponentBytes == 0 || r.ComponentBytes > 64<<20 ||
			(r.Output != r.Directory || r.Kind == "repository") && (r.Kind == "source" || filepath.Dir(r.Output) != filepath.Join(r.Directory, ".bunker") || !buildFolder.MatchString(filepath.Base(r.Output))) {
			return ErrControl
		}
		if _, err := wasmapp.ParseReceipt(r.Receipt); err != nil {
			return ErrControl
		}
	case "running", "failed", "interrupted", "changed":
		if len(r.Receipt) > 0 || r.Output != "" || r.ComponentBytes != 0 {
			return ErrControl
		}
	default:
		return ErrControl
	}
	return nil
}
