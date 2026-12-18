package manifest

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	v, err := os.ReadFile("../../../" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(v)
}
func TestRoundTrip(t *testing.T) {
	text := fixture(t, "paper-index.yaml")
	form := fixture(t, "tests/fixtures/plan.json")
	expected := strings.TrimSpace(fixture(t, "tests/fixtures/plan.cbor.hex"))
	p, err := ParseYAML([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := p.Canonical()
	if err != nil || hex.EncodeToString(raw) != expected {
		t.Fatalf("CBOR golden mismatch: %v", err)
	}
	for _, src := range []string{form, strings.Replace(form, ",\n    \"max_spend_microunits\": \"0\"", "", 1)} {
		q, err := ParseForm([]byte(src))
		if err != nil || !reflect.DeepEqual(p, q) {
			t.Fatal("form mismatch", err)
		}
		b, err := q.Canonical()
		if err != nil || !bytes.Equal(raw, b) {
			t.Error("form CBOR mismatch", err)
		}
	}
	for _, fuel := range []string{"9007199254740993", "18446744073709551615"} {
		py, err := ParseYAML([]byte(strings.Replace(text, "10000000", fuel, 1)))
		if err != nil {
			t.Fatal(err)
		}
		pf, err := ParseForm([]byte(strings.Replace(form, "10000000", fuel, 1)))
		if err != nil || !reflect.DeepEqual(py, pf) {
			t.Fatal("large number mismatch", err)
		}
		out, _ := json.Marshal(py)
		if !strings.Contains(string(out), `"fuel_per_event":"`+fuel+`"`) {
			t.Fatal("lost precision")
		}
	}
	absent, err := ParseYAML([]byte(strings.Replace(text, "max_spend_microunits: 0", "", 1)))
	if err != nil || !reflect.DeepEqual(p, absent) {
		t.Error("absent ceiling must be zero", err)
	}
}
func TestRejectManifest(t *testing.T) {
	text := fixture(t, "paper-index.yaml")
	for _, pair := range [][2]string{
		{"name: paper-index", "name: paper-index\nname: paper-index"}, {"name: paper-index", "name: &x paper-index"},
		{"name: paper-index", "name: !!str paper-index"}, {"state_bytes: 0", ""}, {"state_bytes: 0", "state_bytes: null"},
		{"state_bytes: 0", "state_bytes: 1"}, {"max_spend_microunits: 0", "max_spend_microunits: 1"},
		{"10000000", "18446744073709551616"}, {"262144", "4294967296"}, {"262144", "0.1"}, {"262144", "-1"}, {"262144", "0x20"}, {"262144", "032"},
		{"./paper-index", "./../project"}, {"./paper-index", "./x\u0085y"}, {"./paper-index", "/tmp/agent"},
		{"[search, document]", "[search, search]"}, {"capabilities: []", "capabilities: [admin]"},
		{"remote_if_available: 2", "remote_if_available: 1"}, {"private_processing: wait-for-owner", "private_processing: run"},
		{"https: disabled", "https: enabled"}, {"name: paper-index", "name: paper-index\nfoo: bar"},
	} {
		changed := strings.Replace(text, pair[0], pair[1], 1)
		if changed == text {
			t.Fatal("incorrect test mutation", pair)
		}
		if _, err := ParseYAML([]byte(changed)); err == nil {
			t.Error("accepted", pair)
		}
	}
	for _, v := range []string{text + "\n---\n{}", text + strings.Repeat(" ", MaxBytes), text + "\xff", ""} {
		if _, err := ParseYAML([]byte(v)); err == nil {
			t.Error("accepted malformed YAML")
		}
	}
}

func TestPreviewOwnsItsPlan(t *testing.T) {
	p, err := ParseYAML([]byte(fixture(t, "paper-index.yaml")))
	if err != nil {
		t.Fatal(err)
	}
	view, err := p.Preview()
	if err != nil {
		t.Fatal(err)
	}
	p.Network.PublicRoutes[0] = "changed"
	p.Author.RequestableEffects[0] = "admin"
	check, err := view.Plan.Preview()
	if err != nil || check.Digest != view.Digest {
		t.Fatal("preview was aliased", err)
	}
}
func TestForm(t *testing.T) {
	form := fixture(t, "tests/fixtures/plan.json")
	for _, pair := range [][2]string{
		{`"api":`, `"\u0061pi":"bad","api":`}, {`"0"`, `0`}, {`"0"`, `null`}, {`"0"`, `"00"`},
		{"./paper-index", `./bad\tpath`}, {"./paper-index", `./bad\u202epath`}, {"./paper-index", `./bad\u007fpath`}, {"./paper-index", "./bad\u0085path"}, {"./paper-index", `./bad\ud800`},
	} {
		if _, err := ParseForm([]byte(strings.Replace(form, pair[0], pair[1], 1))); err == nil {
			t.Error("accepted", pair)
		}
	}
	p, err := ParseForm([]byte(strings.Replace(form, "./paper-index", `./\ud83c\udf31`, 1)))
	if err != nil || p.Build.Source != "./🌱" {
		t.Fatal(err)
	}
	p.Build.Source = "./bad\u202epath"
	if _, err := p.Canonical(); err == nil {
		t.Error("accepted ambiguous programmatic source")
	}
}
func FuzzManifest(f *testing.F) {
	f.Add([]byte("name: paper"))
	f.Add([]byte(`{"a":1}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, parse := range []func([]byte) (Plan, error){ParseYAML, ParseForm} {
			if p, err := parse(b); err == nil {
				if _, err := p.Canonical(); err != nil {
					t.Fatal(err)
				}
			}
		}
	})
}
