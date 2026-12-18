package paper

import (
	"bytes"
	"testing"
)

func TestPaperContract(t *testing.T) {
	if !ValidInput("search", bytes.Repeat([]byte("x"), MaxInput)) || !ValidInput("search", nil) || !ValidInput("document", []byte("p001")) {
		t.Fatal("valid query rejected")
	}
	if ValidInput("search", bytes.Repeat([]byte("x"), MaxInput+1)) || ValidInput("search", []byte{0xff}) || ValidInput("document", []byte("P001")) || ValidInput("document", []byte("p002\n")) || ValidInput("file", nil) {
		t.Fatal("invalid query accepted")
	}
	if !ValidReply("search", []byte{}) || !ValidReply("search", []byte("p002\np003")) || !ValidReply("document", bytes.Repeat([]byte("t"), MaxReply)) {
		t.Fatal("valid reply rejected")
	}
	for _, bad := range [][]byte{nil, []byte("p001\n"), []byte("p003\np003"), []byte("p003\np002"), []byte("p002\r\np003"), []byte("p2"), {0xff}} {
		if ValidReply("search", bad) {
			t.Fatal("invalid search reply accepted")
		}
	}
	for _, bad := range [][]byte{nil, {}, []byte("title\n"), []byte("\x1b[0m"), []byte("x\x00"), {0xff}, bytes.Repeat([]byte("t"), MaxReply+1)} {
		if ValidReply("document", bad) {
			t.Fatal("invalid document accepted")
		}
	}
	if ValidReply("file", []byte("title")) {
		t.Fatal("unexpected response route accepted")
	}
}
