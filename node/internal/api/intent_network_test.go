package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
)

func TestPlanApprovalBindsManifestNetwork(t *testing.T) {
	f := authSetup(t)
	ctx := context.WithValue(f.ctx, callerKey{}, "cli-fixture")
	pub, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	owner, err := identity.PinOwner("research", hex.EncodeToString(pub))
	if err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(ctx, privateEndpoint(t).dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	c := &control{cfg: Config{Owner: owner, State: db}, auth: f.server,
		previews: make(map[previewID]planPreview), approvals: make(map[string]approval), commits: make(chan struct{}, 1)}
	source, err := os.ReadFile("../../../paper-index.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// Both signatures match the pinned issuer, authority network and exact
	// preview digest. Only one of the two manifests targets that network.
	for _, alias := range []string{"demo", "research"} {
		yaml := bytes.ReplaceAll(source, []byte("research"), []byte(alias))
		preview, err := c.Plan(ctx, &v1.PlanRequest{ManifestYaml: yaml})
		if err != nil {
			t.Fatal("preview", err)
		}
		p, err := manifest.ParseForm(preview.NormalizedJson)
		if err != nil || p.Network.Alias != alias {
			t.Fatal("unexpected preview network", err)
		}
		digest := [32]byte(preview.PlanSha256)
		now := f.clock.Now()
		raw, err := records.SignPlan(secret, "research", digest, now.Add(10*time.Minute))
		if err != nil || records.VerifyPlan(raw, pub, "research", digest, now) != nil {
			t.Fatal("invalid fixture approval", err)
		}
		hash := sha256.Sum256(raw)
		deploy := &v1.DeployRequest{Header: f.header(), PlanSha256: digest[:], ApprovalId: hex.EncodeToString(hash[:])}
		approve := &v1.ApprovalRequest{PlanSha256: digest[:], Authorization: raw}
		if got, err := c.Approve(context.WithValue(ctx, callerKey{}, "other"), approve); got != nil || !errors.Is(err, unavailable) {
			t.Fatal("preview crossed callers")
		}
		got, err := c.Approve(ctx, approve)
		if alias != "research" {
			if got != nil || !errors.Is(err, unavailable) || len(c.approvals) != 0 {
				t.Fatal("enrolled approval for wrong manifest network")
			}
			if intent, err := c.Deploy(ctx, deploy); intent != nil || !errors.Is(err, unavailable) {
				t.Fatal("created cross-network intent")
			}
			continue
		}
		if err != nil || got.GetApprovalId() != deploy.ApprovalId {
			t.Fatal("matching network refused", err)
		}
		intent, err := c.Deploy(ctx, deploy)
		if err != nil || intent.GetPhase() != storage.IntentPending {
			t.Fatal("missing intent", err)
		}
		f.clock.Advance(10 * time.Minute)
		if _, err := c.Approve(ctx, approve); !errors.Is(err, unavailable) {
			t.Fatal("expired approval accepted")
		}
		if retry, err := c.Deploy(ctx, deploy); err != nil || retry.GetDeploymentId() != intent.DeploymentId {
			t.Fatal("lost idempotent retry after approval expiry", err)
		}
	}
}
