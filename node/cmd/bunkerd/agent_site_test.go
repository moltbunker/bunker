//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/site"
	"bunker.local/node/internal/sitebuild"
	"bunker.local/node/internal/wasmapp"
)

func TestSiteAddressPrepareAndRestore(t *testing.T) {
	f := newAgentFixture(t)
	ctx := t.Context()
	src := filepath.Join(filepath.Dir(f.profile), "public")
	if err := os.Mkdir(src, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "index.html"), []byte("<title>Site test</title>"), 0600); err != nil {
		t.Fatal(err)
	}
	pack, err := sitebuild.Pack(ctx, src)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(src), "website")
	if err := pack.Save(ctx, path); err != nil {
		t.Fatal(err)
	}
	component, receipt := sha256.Sum256(pack.Component), sha256.Sum256(pack.Record())
	request := func(id string) *v1.PrepareAgentRequest {
		q := f.request(id, 600)
		q.BuildDir, q.Input, q.Component, q.Receipt = path, []byte(sitebuild.Probe), component[:], receipt[:]
		return q
	}

	h := f.open(t)
	other, _ := f.prepare(t, h, f.request("other-agent", 600))
	if other.SiteUrl != "" {
		t.Fatal("ordinary agent received a website address")
	}
	first, raw := f.prepare(t, h, request("first-site"))
	second, _ := f.prepare(t, h, request("second-site"))
	if first.SiteUrl != site.URL([32]byte(f.owner), [32]byte(first.Id)) ||
		second.SiteUrl == "" || second.SiteUrl == first.SiteUrl {
		t.Fatal("wrong names on two releases of one package")
	}
	h.Close()

	restored := f.open(t)
	for _, old := range []*v1.Agent{first, second, other} {
		agent, err := restored.find([32]byte(old.Id), [32]byte(old.Release))
		if err != nil || restored.show(agent).SiteUrl != old.SiteUrl {
			t.Fatal("restart changed an existing name", err)
		}
	}
	again, repeated := f.prepare(t, restored, request("first-site"))
	if !bytes.Equal(raw, repeated) || first.SiteUrl != again.SiteUrl {
		t.Fatal("retry changed a prepared website")
	}

	// An unrecognized record must remain untouched until a compatible
	// daemon can restore all of its permissions.
	restored.Close()
	record := filepath.Join(agentDir(h.root, [32]byte(first.Id)), agentRecordFile)
	body, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	changed := append(body[:len(body)-1], `,"unknown":["grant"]}`...)
	if os.Chmod(record, 0600) != nil || os.WriteFile(record, changed, 0600) != nil {
		t.Fatal("write extended record")
	}
	h = f.open(t)
	if agentState(t, h, first.Id) != v1.Agent_STATE_UNSPECIFIED || agentState(t, h, second.Id) != v1.Agent_STATE_PREPARED {
		t.Fatal("unexpected agent selection after restart")
	}
	if got, err := os.ReadFile(record); err != nil || !bytes.Equal(got, changed) {
		t.Fatal("incompatible agent record was altered", err)
	}
}

func TestSitePlacementWatchers(t *testing.T) {
	r := wasmapp.Release{Version: 3, Routes: []string{sitebuild.Route}, Probe: []byte(sitebuild.Probe)}
	for _, paid := range []bool{false, true} {
		for n := 0; n <= 8; n++ {
			p := &fleetPlace{Paid: paid, Watchers: make([]string, n)}
			want := n == 3 || paid && n == 6
			if p.validSiteWatchers(r) != want || !p.validSiteWatchers(wasmapp.Release{}) {
				t.Fatalf("unexpected watcher decision for %d peers, paid=%v", n, paid)
			}
		}
	}
}
