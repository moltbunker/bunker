package runtime

import (
	"bytes"
	"errors"
	"testing"
	"testing/iotest"

	"bunker.local/node/internal/rpc"
	wire "bunker.local/node/internal/rpc/workerv1"
)

func TestPaperFragmentedExchange(t *testing.T) {
	const generation = 1<<53 + 1
	nonce := bytes.Repeat([]byte{7}, 32)
	req := request([]byte("transport fixture"), "search", "query")
	var stream bytes.Buffer
	for _, f := range []*wire.Frame{
		{Major: rpc.Major, Generation: generation, Body: &wire.Frame_Ready{Ready: &wire.Ready{Nonce: nonce}}},
		{Major: rpc.Major, Generation: generation, Body: &wire.Frame_Result{Result: &wire.Result{RequestId: req.RequestId, Outcome: &wire.Result_Decision{Decision: &wire.Decision{Reply: []byte{}}}}}},
	} {
		if err := rpc.WriteFrame(&stream, f); err != nil {
			t.Fatal(err)
		}
	}
	data := stream.Bytes()
	for n := 0; n <= len(data); n++ {
		var input buffer
		result, err := exchange(&input, iotest.OneByteReader(bytes.NewReader(data[:n])), generation, nonce, testGrant(req), req)
		if n < len(data) {
			if result != nil || !errors.Is(err, ErrProtocol) {
				t.Fatalf("truncation after %d bytes accepted", n)
			}
		} else if err != nil || result.GetDecision().Reply == nil || len(result.GetDecision().Reply) != 0 {
			t.Fatal("complete fragmented response lost empty reply", err)
		}
	}
}
