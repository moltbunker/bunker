package rpc

import (
	"strings"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func storageFrame(action string) *v1.PrivateStorageRequest {
	q := &v1.PrivateStorageRequest{Header: controlHeader(), Action: action, Owner: agentPin(1)}
	if action != "discover" {
		q.Agent, q.Seed, q.Data, q.Local, q.Certificate = agentPin(2), agentPin(3), agentPin(4), agentPin(5), []byte{1}
	}
	return q
}

func TestPrivateStorageWireRoundTrip(t *testing.T) {
	codec := controlCodec{}
	roundTrip := func(msg proto.Message) {
		t.Helper()
		wire, err := codec.Marshal(msg)
		if err != nil {
			t.Fatal("marshal", err)
		}
		defer wire.Free()
		decoded := msg.ProtoReflect().New().Interface()
		if err := codec.Unmarshal(wire, decoded); err != nil || !proto.Equal(msg, decoded) {
			t.Fatal("storage message changed", err)
		}
	}
	// Each line is a full request shape. Flip each optional field individually
	// to verify both omission of required fields and injection of extra fields.
	for action, fields := range map[string]string{
		"discover": "", "list": "", "init": "ttl", "renew": "revision ttl", "put": "name file revision",
		"run": "name file digest revision", "get": "name file", "export": "file", "delete": "name revision",
		"handoff": "node revision", "recover": "revision", "erase": "revision",
		"secret-list": "", "secret-set": "name file", "secret-grant": "name node binding ttl",
		"secret-use": "name node binding", "secret-run": "name file digest node binding",
		"secret-revoke": "name", "secret-remove": "name",
	} {
		t.Run(action, func(t *testing.T) {
			options := map[string]func(*v1.PrivateStorageRequest){
				"name":     func(q *v1.PrivateStorageRequest) { q.Name = "counter" },
				"file":     func(q *v1.PrivateStorageRequest) { q.File = "/private/input" },
				"node":     func(q *v1.PrivateStorageRequest) { q.Node = strings.Repeat("ab", 32) },
				"binding":  func(q *v1.PrivateStorageRequest) { q.Binding = "search" },
				"digest":   func(q *v1.PrivateStorageRequest) { q.Component = agentPin(7) },
				"revision": func(q *v1.PrivateStorageRequest) { q.Revision = 9 },
				"ttl":      func(q *v1.PrivateStorageRequest) { q.Seconds = 86400 },
			}
			frame := func(flip string) *v1.PrivateStorageRequest {
				q := storageFrame(action)
				for key, set := range options {
					if strings.Contains(fields, key) != (flip == key) {
						set(q)
					}
				}
				return q
			}
			q := frame("")
			if err := CheckRequest(q); err != nil {
				t.Fatal("refused complete storage command", err)
			}
			roundTrip(q)
			if action == "secret-run" {
				for _, binding := range []string{"Search", "demo_api", strings.Repeat("a", 64)} {
					bad := frame("")
					bad.Binding = binding
					if CheckRequest(bad) == nil {
						t.Fatal("accepted invalid WASM binding")
					}
				}
			}
			for key := range options {
				if CheckRequest(frame(key)) == nil {
					t.Fatal("accepted wrong argument", key)
				}
			}
			q.IsFile = true
			if (CheckRequest(q) == nil) != (action == "put") {
				t.Fatal("artifact flag accepted outside put or refused on put")
			}
			if action == "put" {
				roundTrip(q)
			}
		})
	}
	roundTrip(&v1.PrivateStorageReply{RequestId: "id", Result: []byte(`{"revision":7,"bytes":42}`)})
}

func TestPrivateStorageWireRejectsInvalidInput(t *testing.T) {
	reject := func(q *v1.PrivateStorageRequest) {
		t.Helper()
		if CheckRequest(q) == nil {
			t.Fatalf("accepted malformed %s request", q.Action)
		}
		raw, err := proto.Marshal(q)
		if err != nil || DecodeControl(raw, new(v1.PrivateStorageRequest)) == nil {
			t.Fatal("malformed request crossed the wire", q.Action)
		}
	}
	for _, change := range []func(*v1.PrivateStorageRequest){
		func(q *v1.PrivateStorageRequest) { q.Owner = agentPin(0) },
		func(q *v1.PrivateStorageRequest) { q.Agent = nil },
		func(q *v1.PrivateStorageRequest) { q.Seed = agentPin(0) },
		func(q *v1.PrivateStorageRequest) { q.Data = agentPin(1)[:31] },
		func(q *v1.PrivateStorageRequest) { q.Local = nil },
		func(q *v1.PrivateStorageRequest) { q.Certificate = nil },
		func(q *v1.PrivateStorageRequest) { q.Certificate = make([]byte, 413) },
		func(q *v1.PrivateStorageRequest) { q.Action = "discover" },
		func(q *v1.PrivateStorageRequest) { q.Action = "unsupported" },
		func(q *v1.PrivateStorageRequest) { q.Header.Proof = agentPin(3) },
	} {
		q := storageFrame("list")
		change(q)
		reject(q)
	}
	for _, digest := range [][]byte{agentPin(0), agentPin(1)[:31], make([]byte, 33)} {
		q := storageFrame("run")
		q.Name, q.File, q.Revision, q.Component = "counter", "/private/agent.wasm", 1, digest
		reject(q)
	}
	for _, file := range []string{"relative", "/", "/private/../input", "/private/\x00", "/" + strings.Repeat("z", 4096)} {
		q := storageFrame("export")
		q.File = file
		reject(q)
	}
	for _, seconds := range []int64{-1, 86399, 86401, 367 * 86400} {
		q := storageFrame("init")
		q.Seconds = seconds
		reject(q)
	}
	for _, change := range []func(*v1.PrivateStorageRequest){
		func(q *v1.PrivateStorageRequest) { q.Node = strings.Repeat("AB", 32) },
		func(q *v1.PrivateStorageRequest) { q.Binding = "host/label" },
		func(q *v1.PrivateStorageRequest) { q.Name = "123" },
		func(q *v1.PrivateStorageRequest) { q.Seconds = 30*86400 + 1 },
	} {
		q := storageFrame("secret-grant")
		q.Node, q.Binding, q.Name, q.Seconds = strings.Repeat("11", 32), "search", "token", 300
		change(q)
		reject(q)
	}
	oversized := []byte(`{"a":"` + strings.Repeat("x", 250<<10) + `"}`)
	for _, result := range [][]byte{nil, []byte("[]"), []byte("{}{}"), []byte("{"), oversized} {
		if CheckPrivateStorageReply(&v1.PrivateStorageReply{RequestId: "id", Result: result}) == nil {
			t.Fatal("accepted malformed storage reply")
		}
	}
}
