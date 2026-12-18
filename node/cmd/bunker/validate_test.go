package main

import (
	"bunker.local/node/internal/manifest"
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

func TestValidate(t *testing.T) {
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
