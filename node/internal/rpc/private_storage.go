package rpc

import (
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"

	"bunker.local/node/internal/policy"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

var (
	storageItem  = regexp.MustCompile("^[A-Za-z0-9._-]{1,128}$")
	storageLabel = regexp.MustCompile("^[A-Za-z][A-Za-z0-9._-]{0,63}$")
)

func storageID(b []byte) bool { return len(b) == 32 && [32]byte(b) != [32]byte{} }

// Accept exactly the arguments for one operation. In particular discovery
// never needs a vault key and secret values never appear in control messages.
func checkPrivateStorageRequest(q *v1.PrivateStorageRequest) error {
	if !validControlProof(q.Header) || !storageID(q.Owner) {
		return ErrControl
	}
	if q.Action == "discover" {
		if len(q.Agent)+len(q.Certificate)+len(q.Local)+len(q.Seed)+len(q.Data) != 0 {
			return ErrControl
		}
	} else if !storageID(q.Agent) || !storageID(q.Seed) || !storageID(q.Data) || !storageID(q.Local) || len(q.Certificate) == 0 || len(q.Certificate) > 412 {
		return ErrControl
	}
	var name, file, node, binding, revision, ttl bool
	if q.Action == "run" || q.Action == "secret-run" {
		if !storageID(q.Component) {
			return ErrControl
		}
	} else if len(q.Component) != 0 {
		return ErrControl
	}
	switch q.Action {
	case "discover", "list", "secret-list":
	case "init":
		ttl = true
	case "renew":
		ttl, revision = true, true
	case "put", "run":
		name, file, revision = true, true, true
	case "secret-run":
		if !policy.ValidBinding(q.Binding) {
			return ErrControl
		}
		name, file, node, binding = true, true, true, true
	case "get", "secret-set":
		name, file = true, true
	case "export":
		file = true
	case "delete":
		name, revision = true, true
	case "handoff":
		node, revision = true, true
	case "recover", "erase":
		revision = true
	case "secret-grant", "secret-use":
		name, node, binding, ttl = true, true, true, q.Action == "secret-grant"
	case "secret-revoke", "secret-remove":
		name = true
	default:
		return ErrControl
	}
	if (q.Name != "") != name || (q.File != "") != file || (q.Node != "") != node || (q.Binding != "") != binding || (q.Revision != 0) != revision || (q.Seconds != 0) != ttl || q.IsFile && q.Action != "put" {
		return ErrControl
	}
	if name && (!storageItem.MatchString(q.Name) || q.Name == "." || q.Name == ".." || strings.HasPrefix(q.Action, "secret-") && !storageLabel.MatchString(q.Name)) {
		return ErrControl
	}
	if file && (len(q.File) > 4096 || !filepath.IsAbs(q.File) || filepath.Clean(q.File) != q.File || q.File == "/" || strings.ContainsRune(q.File, 0)) {
		return ErrControl
	}
	if node {
		id, err := hex.DecodeString(q.Node)
		if err != nil || !storageID(id) || q.Node != strings.ToLower(q.Node) {
			return ErrControl
		}
	}
	if binding && !storageLabel.MatchString(q.Binding) {
		return ErrControl
	}
	if ttl {
		if q.Action == "secret-grant" {
			if q.Seconds < 1 || q.Seconds > 30*86400 {
				return ErrControl
			}
		} else if q.Seconds < 86400 || q.Seconds > 366*86400 || q.Seconds%86400 != 0 {
			return ErrControl
		}
	}
	return nil
}

func CheckPrivateStorageReply(r *v1.PrivateStorageReply) error {
	if r == nil || !ValidRequestID(r.RequestId) || len(r.Result) == 0 || r.Result[0] != '{' || !json.Valid(r.Result) || len(r.Result) > 250<<10 {
		return ErrControl
	}
	return nil
}
