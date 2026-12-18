package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
)

// All paper CLI runs use a fresh authenticated Unix endpoint. No test
// can accidentally consult the user's default daemon.
func startPaperNode(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", projectNodeDir(t))
	startProjectNode(t, defaultProfile())
}

func TestValidate(t *testing.T) {
	startPaperNode(t)
	var result []byte
	for _, args := range [][]string{{"../../../paper-index.yaml"}, {"--form", "../../../tests/fixtures/plan.json"}, {"--form", "-"}} {
		cmd := validateCommand()
		in, err := os.ReadFile("../../../tests/fixtures/plan.json")
		if err != nil {
			t.Fatal(err)
		}
		cmd.SetIn(bytes.NewReader(in))
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		var v manifest.Preview
		if err := json.Unmarshal(out.Bytes(), &v); err != nil || v.Digest != "a9ac83297f1db8e469e2282ab6f088f2c7899fe7187c744c6c8c6d7f3b767e2f" || v.Plan.Name != "paper-index" {
			t.Fatal("bad preview", err)
		}
		if result != nil && !bytes.Equal(out.Bytes(), result) {
			t.Fatal("CLI mismatch")
		}
		result = out.Bytes()
	}
}
func TestInvalidManifest(t *testing.T) {
	startPaperNode(t)
	for _, data := range [][]byte{[]byte("token: fake-secret"), make([]byte, manifest.MaxBytes+1)} {
		cmd := validateCommand()
		cmd.SetArgs([]string{"-"})
		cmd.SetIn(bytes.NewReader(data))
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		if err := cmd.Execute(); err == nil || bytes.Contains(out.Bytes(), []byte("fake-secret")) {
			t.Fatal("accepted or disclosed invalid data")
		}
	}
}

func TestVerifyPlanCLI(t *testing.T) {
	startPaperNode(t)
	owner, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := hex.DecodeString("a9ac83297f1db8e469e2282ab6f088f2c7899fe7187c744c6c8c6d7f3b767e2f")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := records.SignPlan(key, "research", [32]byte(pin), time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"research", "other"} {
		cmd := verifyCommand()
		cmd.SetArgs([]string{"../../../paper-index.yaml", "-", "--network", network, "--owner", hex.EncodeToString(owner)})
		cmd.SetIn(bytes.NewBufferString(hex.EncodeToString(raw)))
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SilenceUsage = true
		err = cmd.ExecuteContext(t.Context())
		if network == "other" {
			if err == nil || out.Len() != 0 {
				t.Fatal("accepted mismatched network")
			}
			continue
		}
		var fields map[string]any
		if err != nil || json.Unmarshal(out.Bytes(), &fields) != nil || fields["signature_verified"] != true || fields["plan_sha256"] != hex.EncodeToString(pin) || fields["network"] != "research" {
			t.Fatal("approval response", err)
		}
	}
}
