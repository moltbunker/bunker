package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"bunker.local/node/internal/records"
)

func TestRetirementScope(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	p := Pin{Network: "research", Owner: [32]byte(pub), Agent: [32]byte{3}, Digest: [32]byte{5}, Generation: 2}
	seal := func(key uint64, value any) []byte {
		fields := map[uint64]any{1: "bunker/retire-release", 2: 1, 3: p.Network, 4: p.Owner, 5: p.Agent, 6: p.Generation, 7: p.Digest}
		if key != 0 {
			fields[key] = value
		}
		body, err := records.Canonical(fields)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := records.Seal(priv, body)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	cert := seal(0, nil)
	if err := VerifyRetirement(p, cert); err != nil {
		t.Fatal(err)
	}
	for k, bad := range map[uint64]any{1: "bunker/public-release", 2: 2, 3: "other", 4: p.Agent, 5: p.Owner, 6: 1, 7: p.Agent, 8: 1} {
		if err := VerifyRetirement(p, seal(k, bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted altered field %d", k)
		}
	}
	for i := range cert {
		cert[i] ^= 1
		if err := VerifyRetirement(p, cert); err == nil {
			t.Fatal("altered byte accepted", i)
		}
		cert[i] ^= 1
	}
	for _, change := range []func(*Pin){
		func(q *Pin) { q.Network = "other" }, func(q *Pin) { q.Generation++ }, func(q *Pin) { q.Digest[31]++ },
		func(q *Pin) { q.Owner = q.Agent }, func(q *Pin) { q.Agent[0]++ },
	} {
		other := p
		change(&other)
		if err := VerifyRetirement(other, cert); err == nil {
			t.Fatal("accepted other pin")
		}
	}
	p.Network = "prod"
	if err := VerifyRetirement(p, seal(0, nil)); err == nil {
		t.Fatal("retirement escaped research network")
	}
}
