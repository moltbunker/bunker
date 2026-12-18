package runtime

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"testing/iotest"
)

type checkInput struct {
	bytes.Buffer
	closed bool
}

func (w *checkInput) Close() error { w.closed = true; return nil }

func TestValidationWire(t *testing.T) {
	core := []byte("\x00asm\x01\x00\x00\x00")
	output := []byte("\x00asm\x0d\x00\x01\x00")
	challenge := [32]byte{1, 2, 3}
	digest := sha256.Sum256(core)
	expected := sha256.Sum256(output)
	reply := append([]byte("BOK1"), challenge[:]...)
	reply = append(reply, digest[:]...)
	reply = append(reply, expected[:]...)
	reply = binary.BigEndian.AppendUint32(reply, uint32(len(output)))
	reply = append(reply, output...)
	for _, tc := range []string{"valid", "local", "paper-for-local", "local-for-paper", "digest", "challenge", "input", "magic", "short", "truncated", "long", "size", "empty", "wrong type", "replaced"} {
		t.Run(tc, func(t *testing.T) {
			frame := bytes.Clone(reply)
			mode := packCore
			switch tc {
			case "local":
				mode = packLocalCore
				copy(frame, "BAK1")
			case "paper-for-local":
				mode = packLocalCore
			case "local-for-paper":
				copy(frame, "BAK1")
			case "digest":
				frame[68] ^= 1
			case "challenge":
				frame[5] ^= 1
			case "input":
				frame[36] ^= 1
			case "magic":
				frame[0] ^= 1
			case "short":
				frame = frame[:32]
			case "truncated":
				frame = frame[:len(frame)-1]
			case "long":
				frame = append(frame, 0)
			case "size":
				binary.BigEndian.PutUint32(frame[100:], maxPortable+1)
			case "empty":
				binary.BigEndian.PutUint32(frame[100:], 0)
			case "wrong type":
				copy(frame[68:], digest[:])
				copy(frame[104:], core)
			case "replaced":
				mode = checkComponent
			}
			in := new(checkInput)
			got, err := validateExchange(in, iotest.OneByteReader(bytes.NewReader(frame)), mode, challenge, digest, core)
			if !in.closed || !bytes.Equal(in.Bytes()[72:], core) || !bytes.Equal(in.Bytes()[4:68], reply[4:68]) ||
				string(in.Bytes()[:4]) != string(mode) || binary.BigEndian.Uint32(in.Bytes()[68:]) != uint32(len(core)) {
				t.Fatal("input framing")
			}
			if tc == "valid" || tc == "local" {
				if err != nil || !bytes.Equal(got.data, output) {
					t.Fatal(err)
				}
			} else if got != nil || err == nil {
				t.Fatal("accepted changed response")
			}
		})
	}
	// Even identical bytes and digests require a paper conformance response.
	copy(reply[:4], "BAK1")
	copy(reply[36:68], expected[:])
	if got, err := validateExchange(new(checkInput), bytes.NewReader(reply), checkComponent, challenge, expected, output); err != ErrProtocol || got != nil {
		t.Fatal("local packaging accepted as a paper check")
	}
}
