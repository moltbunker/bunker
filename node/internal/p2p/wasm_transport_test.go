//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

func TestWasmTransportFrames(t *testing.T) {
	w := wasmHeader{Server: [32]byte{1}, Client: [32]byte{2}, Requester: [32]byte{3}, Provider: [32]byte{4},
		Endpoint: [32]byte{5}, Release: [32]byte{6}, Activation: [32]byte{7}, RouteSize: 5, ApprovalSize: 2, InputSize: 1}
	encode := func(w wasmHeader, body string) []byte {
		t.Helper()
		raw, err := binary.Append(nil, binary.BigEndian, w)
		if err != nil || len(raw) != wasmHeaderSize {
			t.Fatal("header", err)
		}
		return append(raw, body...)
	}
	const body = "shift\x00\x02x"
	parse := func(frame []byte) (WasmRequest, [32]byte, error) {
		return readWasmFrame(bytes.NewReader(frame), wasmQueryProtocol, "tcp", w.Server, w.Requester, w.Provider, w.Endpoint)
	}
	frame := encode(w, body)
	q, binding, err := parse(frame)
	if err != nil || q.Release != w.Release || q.Activation != w.Activation || q.Route != "shift" || !bytes.Equal(q.Approval, []byte{0, 2}) || string(q.Input) != "x" ||
		binding != listingBinding(wasmQueryProtocol, "tcp", frame) {
		t.Fatal("invalid decoded request", err)
	}
	change := bytes.Clone(frame)
	change[len(change)-2] ^= 1
	if _, newBinding, err := parse(change); err != nil || newBinding == binding ||
		binding == listingBinding(wasmReadyProtocol, "tcp", frame) || binding == listingBinding(wasmQueryProtocol, "quic-v1", frame) {
		t.Fatal("transcript omitted approval, protocol or transport")
	}
	for i, damage := range []func(*wasmHeader){
		func(w *wasmHeader) { w.Server[0]++ },
		func(w *wasmHeader) { w.Client = w.Server },
		func(w *wasmHeader) { w.Client = [32]byte{} },
		func(w *wasmHeader) { w.Requester[0]++ },
		func(w *wasmHeader) { w.Provider[0]++ },
		func(w *wasmHeader) { w.Endpoint[0]++ },
		func(w *wasmHeader) { w.Release = [32]byte{} },
		func(w *wasmHeader) { w.Activation = [32]byte{} },
		func(w *wasmHeader) { w.InputSize = ^uint32(0) },
		func(w *wasmHeader) { w.ApprovalSize = 0; w.InputSize += 2 },
	} {
		bad := w
		damage(&bad)
		if _, _, err := parse(encode(bad, body)); !errors.Is(err, ErrDenied) {
			t.Fatal("accepted invalid request", i)
		}
	}
	for _, bad := range [][]byte{frame[:100], frame[:len(frame)-1], append(bytes.Clone(frame), 0), encode(w, "sh/ft\x00\x02x")} {
		if _, _, err := parse(bad); !errors.Is(err, ErrDenied) {
			t.Fatal("accepted invalid framing")
		}
	}
	if _, _, err := readWasmFrame(bytes.NewReader(frame), wasmReadyProtocol, "tcp", w.Server, w.Requester, w.Provider, w.Endpoint); !errors.Is(err, ErrDenied) {
		t.Fatal("accepted query as proof request")
	}
	w.Activation, w.RouteSize, w.ApprovalSize, w.InputSize = [32]byte{}, 0, 0, 0
	ready, _, err := readWasmFrame(bytes.NewReader(encode(w, "")), wasmReadyProtocol, "tcp", w.Server, w.Requester, w.Provider, w.Endpoint)
	if err != nil || ready.Release != w.Release || ready.valid(wasmQueryProtocol) {
		t.Fatal("readiness framing", err)
	}
}

func TestWasmTransportLimits(t *testing.T) {
	q := WasmRequest{Release: [32]byte{1}, Activation: [32]byte{2}, Route: strings.Repeat("a", 63), Approval: make([]byte, 1024), Input: make([]byte, 256<<10)}
	if !q.valid(wasmQueryProtocol) || q.valid(wasmReadyProtocol) || !validWasmReply(wasmReadyProtocol, 1024) ||
		validWasmReply(wasmReadyProtocol, 1025) || validWasmReply(wasmReadyProtocol, 0) ||
		!validWasmReply(wasmQueryProtocol, 0) || !validWasmReply(wasmQueryProtocol, 65537) ||
		!validWasmReply(wasmQueryProtocol, 256<<10) || validWasmReply(wasmQueryProtocol, 256<<10+1) {
		t.Fatal("incorrect request or reply limit")
	}
	// Every exchange is charged as if its reply were 64 KiB. A provider
	// charges a larger reply separately.
	if WasmIncludedOutput != 64<<10 || WasmExchangeBytes != 32+wasmHeaderSize+wasmMaxBody+wasmReplySize+64<<10 {
		t.Fatal("exchange charge changed")
	}
	a, b, c := q, q, q
	a.Input = append(q.Input, 0)
	b.Approval = append(q.Approval, 0)
	c.Route += "b"
	for _, bad := range []WasmRequest{a, b, c} {
		if bad.valid(wasmQueryProtocol) {
			t.Fatal("oversized request accepted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if reply, err := new(Host).QueryWasm(ctx, Contact{}, q); !errors.Is(err, context.Canceled) || reply != nil {
		t.Fatal("canceled query")
	}
}
