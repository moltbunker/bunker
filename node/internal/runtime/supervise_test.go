package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/rpc"
	wire "bunker.local/node/internal/rpc/workerv1"
)

func request(data []byte, route, id string) *wire.Invoke {
	h := sha256.Sum256(data)
	return &wire.Invoke{RequestId: id, Component: data, ComponentSha256: h[:],
		Event:  &wire.Event{Kind: wire.Event_KIND_REQUEST, Route: route, Id: "event"},
		Limits: &wire.Limits{WasmMemoryBytes: 64 << 20, Fuel: 10_000_000, WallMs: 1000, ReplyBytes: 65536}}
}

func testGrant(req *wire.Invoke) invocationGrant {
	return invocationGrant{
		Workload:  sha256.Sum256([]byte("disposable-workload")),
		Component: sha256.Sum256(req.Component),
		Event:     wire.Event_KIND_REQUEST,
		Limits:    policy.Limits{InputBytes: 262144, ReplyBytes: 65536, WasmMemoryBytes: 64 << 20, Fuel: 1_000_000_000, WallMS: 30000},
	}
}

type buffer struct{ bytes.Buffer }

func (*buffer) Close() error { return nil }

func TestRejectStaleWorker(t *testing.T) {
	req := request([]byte("fixture"), "search", "job")
	const epoch = 702
	nonce := bytes.Repeat([]byte{9}, 32)
	for _, tc := range []string{"valid", "old-hello", "old-nonce", "delayed", "different", "trailing", "duplicate", "truncated"} {
		t.Run(tc, func(t *testing.T) {
			var in, out buffer
			ready := &wire.Frame{Major: rpc.Major, Generation: epoch, Body: &wire.Frame_Ready{Ready: &wire.Ready{Nonce: nonce}}}
			result := &wire.Frame{Major: rpc.Major, Generation: epoch, Body: &wire.Frame_Result{Result: &wire.Result{
				RequestId: "job", Outcome: &wire.Result_Decision{Decision: &wire.Decision{Reply: []byte("ok")}}}}}
			switch tc {
			case "old-hello":
				ready.Generation--
			case "old-nonce":
				ready.GetReady().Nonce = make([]byte, 32)
			case "delayed":
				result.Generation--
			case "different":
				result.GetResult().RequestId = "previous"
			}
			for _, frame := range []*wire.Frame{ready, result} {
				if err := rpc.WriteFrame(&out, frame); err != nil {
					t.Fatal(err)
				}
			}
			switch tc {
			case "duplicate":
				if err := rpc.WriteFrame(&out, result); err != nil {
					t.Fatal(err)
				}
			case "trailing":
				out.WriteByte(0)
			case "truncated":
				out.Truncate(out.Len() - 1)
			}
			res, err := exchange(&in, &out, epoch, nonce, testGrant(req), req)
			if tc == "valid" {
				if err != nil || string(res.GetDecision().GetReply()) != "ok" {
					t.Fatal("valid response rejected", err)
				}
			} else if res != nil || !errors.Is(err, ErrProtocol) {
				t.Fatal("invalid response returned", tc)
			}
		})
	}
}

func TestRetryBeforeStartOnly(t *testing.T) {
	for _, test := range []struct {
		err  error
		want int
	}{{errBusy, 2}, {ErrProtocol, 1}, {ErrWorker, 1}, {ErrIsolation, 1}, {nil, 1}} {
		n := 0
		_, err := retryStart(t.Context(), func() (*wire.Result, error) { n++; return nil, test.err })
		if n != test.want || err != test.err {
			t.Error(n, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	n := 0
	_, err := retryStart(ctx, func() (*wire.Result, error) { cancel(); n++; return nil, errBusy })
	if n != 1 || !errors.Is(err, context.Canceled) {
		t.Error("retry after cancellation")
	}
}
