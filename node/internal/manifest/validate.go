package manifest

import (
	"errors"
	"io/fs"
	"regexp"
	"slices"
	"strings"
)

var label = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")

// Validate recognizes only the public, zero-price stateless profile. It
// checks intent, never grants running or publishing rights.
func (p Plan) Validate() error {
	for _, list := range [][]string{p.Network.PublicRoutes, p.Author.RequestableEffects} {
		if list == nil || len(list) > 64 {
			return errors.New("missing or oversized list")
		}
		for i, v := range list {
			if slices.Contains(list[:i], v) {
				return errors.New("duplicate item")
			}
		}
	}
	if p.API != "moltbunker/v1alpha1" || p.Interface != "moltbunker:runtime/agent@0.1.0" || !label.MatchString(p.Name) {
		return errors.New("unsupported plan identity or interface")
	}
	b := p.Build
	if strings.IndexFunc(b.Source, forbidden) != -1 {
		return errors.New("invalid build source")
	}
	relative, ok := strings.CutPrefix(b.Source, "./")
	if !ok || relative == "." || !fs.ValidPath(relative) || len(b.Source) > 256 || strings.ContainsAny(relative, "\\:\x00\r\n") || b.Visibility != "public" || b.Artifact != "wasm-component" || b.Recipe != "rust-component-v1" {
		return errors.New("unsupported build or unsafe source reference")
	}
	if !slices.Equal(b.RequiredChecks, []string{"interface", "imports", "resource-limits", "fixture-queries", "secret-scan"}) {
		return errors.New("invalid build checks")
	}
	n := p.Network
	if !label.MatchString(n.Alias) || n.Membership != "open-read" || n.HTTPS != "disabled" || n.Protocol != "/"+n.Alias+"/"+p.Name+"/1" || len(n.PublicRoutes) == 0 {
		return errors.New("unsupported network selection")
	}
	for _, route := range n.PublicRoutes {
		if !label.MatchString(route) {
			return errors.New("invalid route")
		}
	}
	s := p.Service
	l := s.Limits
	if s.Role != "stateless" || s.Input != "public-index-v1" || s.Capabilities == nil || len(s.Capabilities) != 0 || l.StateBytes != 0 || l.EffectsPerEvent != 0 {
		return errors.New("stateless service must have no authority")
	}
	if l.InputBytes == 0 || l.InputBytes > 1<<20 || l.ReplyBytes == 0 || l.ReplyBytes > 1<<20 || l.WasmMemoryBytes == 0 || l.WasmMemoryBytes > 1<<30 || l.FuelPerEvent == 0 || l.WallMS == 0 || l.WallMS > 60000 || l.ParallelEvents == 0 || l.ParallelEvents > 64 {
		return errors.New("unsupported service resource limit")
	}
	a := p.Placement
	if a.DesiredInstances == 0 || a.DesiredInstances > 64 || a.LocalIfAvailable > 1 || uint64(a.LocalIfAvailable)+uint64(a.RemoteIfAvailable) != uint64(a.DesiredInstances) || a.RemoteStorageCopies > a.RemoteIfAvailable || a.MinimumReady == 0 || a.MinimumReady > a.DesiredInstances || a.ProviderClass != "interruptible" || a.DurationSeconds == 0 || a.DurationSeconds > 86400 || a.MaxSpendMicrounits != 0 {
		return errors.New("unsupported placement or nonzero spending")
	}
	if p.Offline != (Offline{PublicQueries: "serve-pinned-release", PrivateSubmissions: "queue-ciphertext", PrivateProcessing: "wait-for-owner", PrivilegedChanges: "wait-for-owner", AfterExpiry: "stop-serving"}) {
		return errors.New("unsupported offline policy")
	}
	author := p.Author
	if !label.MatchString(author.Policy) || author.PublishTarget != n.Alias+"/"+p.Name || author.Approval != "delegated-within-policy" || author.MaxBuildsPerRevision == 0 || author.MaxBuildsPerRevision > 2 || !slices.Equal(author.ChangesRequiringNewGrant, []string{"new-capability", "new-destination", "new-data-class", "increased-budget"}) {
		return errors.New("invalid author policy")
	}
	for _, effect := range author.RequestableEffects {
		if !slices.Contains([]string{"build", "propose-release", "start-service"}, effect) {
			return errors.New("unsupported author effect")
		}
	}
	return nil
}
