//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"io"
	"testing"
	"testing/iotest"
)

func TestMailboxTransport(t *testing.T) {
	h := &Host{network: "lab"}
	if h.mailboxProtocol() != "/bunker/lab/mailbox/1.0.0" {
		t.Fatal("wrong mailbox protocol")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := h.ExchangeMailbox(canceled, Contact{}, MailboxRequest{}, nil); err != context.Canceled {
		t.Fatal("cancellation lost")
	}
	if _, err := h.ExchangeMailbox(t.Context(), Contact{}, MailboxRequest{}, nil); err != ErrDisabled {
		t.Fatal("disabled host accepted a request")
	}

	nonce := [32]byte{1}
	slot := [32]byte{2}
	challenge := [32]byte{3}
	for _, tc := range []struct {
		action                               MailboxAction
		minData, maxData, minReply, maxReply int
	}{
		{MailboxPut, 64, 32768, 1, 2048},
		{MailboxRead, 0, 0, 64, 32768},
		{MailboxConfirm, 64, 4096, 1, 2048},
		{MailboxReceipt, 0, 0, 64, 4096},
	} {
		r := MailboxRequest{Action: tc.action, Slot: slot, Challenge: challenge}
		for _, n := range []int{0, 1, 63, 64, 4096, 4097, 32768, 32769} {
			r.Data = make([]byte, n)
			want := n >= tc.minData && n <= tc.maxData
			if r.Valid() != want {
				t.Fatalf("action %d accepted wrong data length %d", tc.action, n)
			}
		}
		for _, n := range []int{-32, 0, 1, 63, 64, 2048, 2049, 4096, 4097, 32768, 32769} {
			if r.replyValid(n) != (n >= tc.minReply && n <= tc.maxReply) {
				t.Fatalf("action %d accepted wrong reply length %d", tc.action, n)
			}
		}
	}
	raw := bytes.Join([][]byte{nonce[:], {byte(MailboxPut)}, slot[:], challenge[:], bytes.Repeat([]byte{9}, 32768)}, nil)
	frame, err := readMailboxFrame(iotest.OneByteReader(bytes.NewReader(raw)), mailboxHeader+mailboxMaxSubmission)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseMailboxRequest(frame, nonce)
	if err != nil || got.Action != MailboxPut || got.Slot != slot || got.Challenge != challenge || !bytes.Equal(got.Data, raw[97:]) {
		t.Fatal("fragmented frame did not round trip")
	}
	for _, stream := range []io.Reader{
		bytes.NewReader(append(bytes.Clone(raw), 0)),
		io.MultiReader(bytes.NewReader(raw), iotest.ErrReader(io.ErrUnexpectedEOF)),
	} {
		if _, err := readMailboxFrame(stream, len(raw)); err != ErrDenied {
			t.Fatal("accepted oversized or reset frame")
		}
	}
	for _, mutate := range []func([]byte) []byte{
		func(b []byte) []byte { return b[:96] },
		func(b []byte) []byte { b[0]++; return b },
		func(b []byte) []byte { b[32] = 255; return b },
		func(b []byte) []byte { b[33] = 0; return b },
		func(b []byte) []byte { b[65] = 0; return b },
		func(b []byte) []byte { b[65] = nonce[0]; return b },
	} {
		if _, err := parseMailboxRequest(mutate(bytes.Clone(raw)), nonce); err != ErrDenied {
			t.Fatal("malformed or replayed request")
		}
	}
}
