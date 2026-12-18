//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"testing"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/wasmapp"
)

type standaloneBuild struct {
	api.Builder
	dir       string
	raw, data []byte
}

func (b standaloneBuild) InspectWasmRelease(ctx context.Context, dir string) ([]byte, []byte, error) {
	if dir != b.dir {
		return nil, nil, errors.New("wrong directory")
	}
	return b.raw, b.data, ctx.Err()
}

func TestWasmReleaseCommand(t *testing.T) {
	// No build files exist at this path. Only the daemon has the bytes.
	probe := []byte{0, 255, 'a'}
	pin := func(s string) string { return buildHex(sha256.Sum256([]byte(s))) }
	b := standaloneBuild{dir: filepath.Join(t.TempDir(), "build"), data: []byte("\x00asm\x0d\x00\x01\x00test")}
	component := buildHex(sha256.Sum256(b.data))
	raw, err := json.Marshal(wasmapp.Receipt{
		Profile: "local-c-v1", Source: pin("source"), Kit: pin("kit"), Image: pin("image"), Core: pin("core"), Route: "shift",
		Input: buildHex(sha256.Sum256(probe)), Expected: pin("expected"), Component: component, Builds: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	b.raw = raw
	receipt := buildHex(sha256.Sum256(raw))
	c := deployControl(t, b)
	kit, image, pins, bootstrap := macReviewKit, macReviewImage, macWasmPins, bootstrapNode
	t.Cleanup(func() { macReviewKit, macReviewImage, macWasmPins, bootstrapNode = kit, image, pins, bootstrap })
	macReviewKit, macReviewImage, macWasmPins = pin("kit"), pin("image"), ""
	bootstrapNode = func(ctx context.Context, dir string) error {
		if dir != c.dir {
			return errors.New("wrong node")
		}
		return ctx.Err()
	}
	key := func(n byte) string {
		return hex.EncodeToString(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)).Public().(ed25519.PublicKey))
	}
	args := []string{b.dir, "--node", c.dir, "--public", "--owner", key(1), "--agent", pin("agent"),
		"--sha256", component, "--receipt-sha256", receipt, "--generation", "41", "--previous", pin("previous"), "--seconds", "750", "--stdin", "--allow-route", "ping"}
	var providers []string
	for i := 1; i <= 3; i++ {
		provider := fmt.Sprintf("%s@/ip4/127.0.0.1/tcp/890%d", key(byte(i+1)), i)
		providers = append(providers, provider)
		args = append(args, "--provider", provider)
	}
	spare := "3=" + key(5) + "@/ip4/127.0.0.1/udp/8904/quic-v1"
	args = append(args, "--spare", spare)
	var out bytes.Buffer
	run := func(input []byte, args []string) error {
		out.Reset()
		cmd := wasmReleaseCommand()
		cmd.PersistentFlags().String("node", "", "")
		cmd.SetArgs(args)
		cmd.SetIn(bytes.NewReader(input))
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		return cmd.ExecuteContext(t.Context())
	}
	if err := run(probe, args); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Release    string   `json:"release_sha256"`
		Payload    string   `json:"release_hex"`
		Component  string   `json:"component_sha256"`
		Receipt    string   `json:"receipt_sha256"`
		Agent      string   `json:"agent"`
		Generation uint64   `json:"generation"`
		Providers  []string `json:"providers"`
		Spares     []string `json:"spares"`
		Routes     []string `json:"routes"`
		Expires    int64    `json:"expires"`
	}
	dec := json.NewDecoder(&out)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	payload, err := hex.DecodeString(got.Payload)
	if err != nil || got.Release != buildHex(sha256.Sum256(payload)) || got.Component != component || got.Receipt != receipt || got.Agent != pin("agent") ||
		got.Generation != 41 || !slices.Equal(got.Providers, providers) || !slices.Equal(got.Spares, []string{spare}) || !slices.Equal(got.Routes, []string{"shift", "ping"}) {
		t.Fatal("wrong release fields", err)
	}
	r, err := records.DecodeUnsigned[wasmapp.Release](payload)
	if err != nil || r.Expires != got.Expires || r.Expires-r.Issued != 750 || !bytes.Equal(r.Probe, probe) || r.CheckContent(b.data) != nil {
		t.Fatal("wrong release bytes", err)
	}
	for _, bad := range [][]string{append(slices.Clone(args), "--public"), append(slices.Clone(args), "--input", "value"), slices.Delete(slices.Clone(args), 3, 4)} {
		if err := run(probe, bad); err == nil || out.Len() != 0 {
			t.Fatal("ambiguous consent or input", err)
		}
	}
	for _, bad := range [][]byte{nil, make([]byte, 1025)} {
		if err := run(bad, args); !errors.Is(err, errWasmReview) || out.Len() != 0 {
			t.Fatal("wrong probe", err)
		}
	}
	macReviewImage = pin("different")
	if err := run(probe, args); !errors.Is(err, errWasmReview) || out.Len() != 0 {
		t.Fatal("wrong compiler accepted", err)
	}
}
