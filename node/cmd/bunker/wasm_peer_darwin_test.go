//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

func TestWasmReaderCLIOutput(t *testing.T) {
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	r := &pb.WasmReaderReply{Release: bytes.Repeat([]byte{1}, 32), Activation: bytes.Repeat([]byte{2}, 32), Evidence: []byte{1, 2}}
	if err := writeReaderResult(cmd, r); err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if json.Unmarshal(out.Bytes(), &fields) != nil || len(fields) != 4 || fields["ready"] != float64(3) || fields["evidence_hex"] != "0102" ||
		fields["release_sha256"] != strings.Repeat("01", 32) || fields["activation_sha256"] != strings.Repeat("02", 32) {
		t.Fatal(out.String())
	}
	r.Evidence, r.Slot, r.Provider = nil, 2, bytes.Repeat([]byte{3}, 32)
	for _, tc := range []struct {
		raw     []byte
		text    any
		encoded string
	}{
		{[]byte("hi"), "hi", "aGk="},
		{[]byte{0xff}, nil, "/w=="},
		{nil, "", ""},
	} {
		out.Reset()
		fields = nil
		r.Reply = tc.raw
		if err := writeReaderResult(cmd, r); err != nil {
			t.Fatal(err)
		}
		if json.Unmarshal(out.Bytes(), &fields) != nil || fields["reply"] != tc.text || fields["reply_base64"] != tc.encoded ||
			fields["slot"] != float64(2) || fields["provider"] != strings.Repeat("03", 32) {
			t.Fatal(out.String())
		}
	}
}

func TestWasmReaderCLIInput(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "meeting")
	if err := os.WriteFile(path, []byte{0, 1, 2}, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readerMeetingFile(path); err != nil || !bytes.Equal(got, []byte{0, 1, 2}) {
		t.Fatal(err)
	}
	link := filepath.Join(root, "alias")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readerMeetingFile(link); err == nil {
		t.Fatal("accepted a link")
	}
	if err := os.WriteFile(path, make([]byte, rpc.MaxReaderMeeting+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readerMeetingFile(path); err == nil {
		t.Fatal("accepted oversized meeting list")
	}
}
