package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func releasePublicKey(n byte) []byte {
	return ed25519.NewKeyFromSeed(agentPin(n)).Public().(ed25519.PublicKey)
}

func wasmReleaseRequest(t *testing.T) *v1.PrepareWasmReleaseRequest {
	t.Helper()
	q := &v1.PrepareWasmReleaseRequest{
		Header:    &v1.Header{Major: rpc.Major, Profile: "lab", RequestId: "release"},
		Directory: "/work/build", Owner: releasePublicKey(1), Agent: agentPin(2),
		Component: agentPin(3), Receipt: agentPin(4), Public: true,
		Generation: 1, Seconds: 900, AdditionalRoutes: []string{"ping"},
	}
	for i := 1; i <= 3; i++ {
		q.Providers = append(q.Providers, &v1.WasmReleasePeer{
			Slot: uint32(i), Key: releasePublicKey(byte(1 + i)), Endpoint: fmt.Sprintf("/ip4/127.0.0.1/tcp/880%d", i),
		})
	}
	return q
}

type releaseInspector struct {
	Builder
	dir       string
	raw, data []byte
}

func (b *releaseInspector) InspectWasmRelease(ctx context.Context, dir string) ([]byte, []byte, error) {
	b.dir = dir
	return b.raw, b.data, ctx.Err()
}

func releaseBuild(t *testing.T, q *v1.PrepareWasmReleaseRequest) *releaseInspector {
	t.Helper()
	data := make([]byte, artifacts.ChunkSize+3)
	copy(data, "\x00asm\x0d\x00\x01\x00")
	component := sha256.Sum256(data)
	input := sha256.Sum256(q.Probe)
	pin := hex.EncodeToString(agentPin(7))
	raw, err := json.Marshal(wasmapp.Receipt{
		Profile: "local-c-v1", Source: pin, Kit: pin, Image: pin, Core: pin, Route: "shift",
		Input: hex.EncodeToString(input[:]), Expected: pin, Component: hex.EncodeToString(component[:]), Builds: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	receipt := sha256.Sum256(raw)
	q.Component, q.Receipt = component[:], receipt[:]
	return &releaseInspector{raw: raw, data: data}
}

func TestWasmReleaseDraft(t *testing.T) {
	for _, version := range []uint64{1, 2} {
		q := wasmReleaseRequest(t)
		if version == 2 {
			q.Generation, q.Previous = 37, agentPin(5)
			q.Probe = []byte{0, 255, 1}
			q.Spares = []*v1.WasmReleasePeer{{Slot: 2, Key: releasePublicKey(5), Endpoint: "/ip4/127.0.0.1/udp/8811/quic-v1"}}
		}
		b := releaseBuild(t, q)
		c := &control{cfg: Config{Builder: b, Agents: newFakeAgents()}}
		draft, err := c.PrepareWasmRelease(t.Context(), q)
		if err != nil || b.dir != q.Directory || checkWasmReleaseReply(q, draft) != nil {
			t.Fatal("review", err)
		}
		record, err := records.DecodeUnsigned[wasmapp.Release](draft.Payload)
		if err != nil || record.CheckContent(b.data) != nil || len(record.Chunks) != 2 || record.Version != version ||
			record.Generation != q.Generation || record.Probe == nil || !bytes.Equal(record.Probe, q.Probe) ||
			!slices.Equal(record.Routes, []string{"shift", "ping"}) || record.Expires-record.Issued != int64(q.Seconds) ||
			record.Endpoints[2] != q.Providers[2].Endpoint || record.Expected != [32]byte(agentPin(7)) {
			t.Fatal("unexpected unsigned record", err)
		}
		if version == 2 && (record.Previous != [32]byte(q.Previous) || len(record.Spares) != 1 || record.Spares[0].Slot != 2) {
			t.Fatal("lost successor or spare binding")
		}
		for name, change := range map[string]func(*v1.PrepareWasmReleaseRequest){
			"request":   func(v *v1.PrepareWasmReleaseRequest) { v.Header.RequestId = "another" },
			"agent":     func(v *v1.PrepareWasmReleaseRequest) { v.Agent[0]++ },
			"owner":     func(v *v1.PrepareWasmReleaseRequest) { v.Owner = releasePublicKey(8) },
			"probe":     func(v *v1.PrepareWasmReleaseRequest) { v.Probe = []byte("wrong") },
			"receipt":   func(v *v1.PrepareWasmReleaseRequest) { v.Receipt[0]++ },
			"component": func(v *v1.PrepareWasmReleaseRequest) { v.Component[0]++ },
			"time":      func(v *v1.PrepareWasmReleaseRequest) { v.Seconds++ },
			"route":     func(v *v1.PrepareWasmReleaseRequest) { v.AdditionalRoutes[0] = "other" },
			"provider":  func(v *v1.PrepareWasmReleaseRequest) { v.Providers[0].Endpoint = "/ip4/127.0.0.1/tcp/9901" },
			"history":   func(v *v1.PrepareWasmReleaseRequest) { v.Generation++; v.Previous = agentPin(9) },
			"spares": func(v *v1.PrepareWasmReleaseRequest) {
				v.Spares = []*v1.WasmReleasePeer{{Slot: 1, Key: releasePublicKey(6), Endpoint: "/ip4/127.0.0.1/tcp/9902"}}
			},
		} {
			other := proto.Clone(q).(*v1.PrepareWasmReleaseRequest)
			change(other)
			if checkWasmReleaseReply(other, draft) == nil {
				t.Errorf("accepted changed %s", name)
			}
		}
		record.Issued -= int64(challengeTTL/time.Second) + 2
		record.Expires = record.Issued + int64(q.Seconds)
		draft.Payload, err = record.Payload(time.Now())
		if err != nil || checkWasmReleaseReply(q, draft) == nil {
			t.Fatal("old draft reused", err)
		}
	}
}

func TestWasmReleaseInvalidBuild(t *testing.T) {
	q := wasmReleaseRequest(t)
	b := releaseBuild(t, q)
	c := &control{cfg: Config{Builder: b, Agents: newFakeAgents()}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.PrepareWasmRelease(ctx, q); status.Code(err) != codes.Canceled || b.dir != "" {
		t.Fatal("opened build after cancellation", err)
	}
	for name, change := range map[string]func(*v1.PrepareWasmReleaseRequest){
		"probe":        func(v *v1.PrepareWasmReleaseRequest) { v.Probe = []byte("wrong") },
		"receipt":      func(v *v1.PrepareWasmReleaseRequest) { v.Receipt[0]++ },
		"component":    func(v *v1.PrepareWasmReleaseRequest) { v.Component[0]++ },
		"tested route": func(v *v1.PrepareWasmReleaseRequest) { v.AdditionalRoutes[0] = "shift" },
		"address":      func(v *v1.PrepareWasmReleaseRequest) { v.Providers[0].Endpoint = "/ip4/0.0.0.0/tcp/8000" },
		"issuer":       func(v *v1.PrepareWasmReleaseRequest) { v.Owner = make([]byte, 32); v.Owner[0] = 1 },
	} {
		other := proto.Clone(q).(*v1.PrepareWasmReleaseRequest)
		change(other)
		if draft, err := c.PrepareWasmRelease(t.Context(), other); err == nil || draft != nil {
			t.Errorf("accepted changed %s", name)
		}
	}
	b.data[len(b.data)-1]++
	if draft, err := c.PrepareWasmRelease(t.Context(), q); err == nil || draft != nil {
		t.Fatal("accepted changed component bytes")
	}
}
