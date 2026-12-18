package api

import (
	"crypto/ed25519"
	"crypto/sha256"
	"testing"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
	"google.golang.org/protobuf/proto"
)

func TestWasmReaderReplyBinding(t *testing.T) {
	plan := wasmReleaseRequest(t)
	plan.Spares = []*v1.WasmReleasePeer{{Slot: 1, Key: releasePublicKey(5), Endpoint: "/ip4/127.0.0.1/tcp/8810"}}
	c := &control{cfg: Config{Builder: releaseBuild(t, plan), Agents: newFakeAgents()}}
	draft, err := c.PrepareWasmRelease(t.Context(), plan)
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(agentPin(1))
	release, err := records.DecodeUnsigned[wasmapp.Release](draft.Payload)
	if err != nil {
		t.Fatal(err)
	}
	activation, err := release.Activation(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	seal := func(data []byte) []byte {
		signed, err := records.Seal(key, data)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	pin, act := sha256.Sum256(draft.Payload), sha256.Sum256(activation)
	q := &v1.WasmReaderRequest{
		Header: plan.Header, Action: "query", Public: true, Owner: plan.Owner, Release: pin[:], SignedRelease: seal(draft.Payload),
		Activation: act[:], SignedActivation: seal(activation), Route: "shift", Input: []byte("hello"), Slot: 1,
	}
	r := &v1.WasmReaderReply{
		RequestId: q.Header.RequestId, Generation: 1, RequestSha256: readerRequestDigest(q), Release: q.Release, Activation: q.Activation,
		Slot: 1, Provider: plan.Spares[0].Key, Reply: []byte{0xff},
	}
	if err := checkWasmReaderReply(q, r, 1); err != nil {
		t.Fatal("valid signed spare refused", err)
	}
	for name, change := range map[string]func(*v1.WasmReaderReply){
		"wrong provider":    func(v *v1.WasmReaderReply) { v.Provider = plan.Providers[1].Key },
		"wrong slot":        func(v *v1.WasmReaderReply) { v.Slot = 2; v.Provider = plan.Providers[1].Key },
		"wrong activation":  func(v *v1.WasmReaderReply) { v.Activation[0] ^= 1 },
		"wrong request":     func(v *v1.WasmReaderReply) { v.RequestSha256[0] ^= 1 },
		"wrong generation":  func(v *v1.WasmReaderReply) { v.Generation++ },
		"over signed limit": func(v *v1.WasmReaderReply) { v.Reply = make([]byte, 64<<10+1) },
	} {
		bad := proto.Clone(r).(*v1.WasmReaderReply)
		change(bad)
		if checkWasmReaderReply(q, bad, 1) == nil {
			t.Errorf("accepted %s", name)
		}
	}
	q.Input = []byte("other")
	if checkWasmReaderReply(q, r, 1) == nil {
		t.Fatal("accepted another query")
	}
	q.Action, q.Route, q.Input, q.Slot, q.Activation, q.SignedActivation = "prepare", "", nil, 0, nil, nil
	r.Slot, r.Provider, r.Reply, r.Evidence = 0, nil, nil, []byte("unverified")
	r.RequestSha256 = readerRequestDigest(q)
	if rpc.CheckRequest(q) != nil || checkWasmReaderReply(q, r, 1) == nil {
		t.Fatal("accepted unverified readiness")
	}
}
