package build

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestBootRevisionProtocol(t *testing.T) {
	valid := strings.Repeat("cd", 32)
	hash, ok := guardDigest(valid)
	if !ok || fmt.Sprintf("%x", hash) != valid {
		t.Fatal("valid digest denied")
	}
	for _, bad := range []string{"", strings.Repeat("0", 64), valid[:63], valid + "0", strings.ToUpper(valid), valid[:63] + "\n", valid[:63] + " ", valid[:62] + "gg"} {
		if h, ok := guardDigest(bad); ok || h != [32]byte{} {
			t.Fatal("invalid boot digest accepted")
		}
	}
	media := bootMedia{kernel: [32]byte{1}, base: [32]byte{2}, host: [32]byte{3}}
	pin, err := media.commitment()
	if err != nil {
		t.Fatal(err)
	}
	prev, err := digest([]any{"bunker/hvf-arm64-boot", uint64(2), media.kernel, media.base, media.host})
	if err != nil || pin == prev {
		t.Fatal("previous launch contract accepted", err)
	}
}

func TestBootRevisionHandoff(t *testing.T) {
	for _, index := range []int{6, 7} {
		ctx := t.Context()
		plan, env, src := project(t)
		snapshot, err := Freeze(ctx, plan, env, src, cache(t))
		if err != nil {
			t.Fatal(err)
		}
		p := snapshot.Preview()
		if fmt.Sprintf("%x", p.Revision) != "40603db3471bfc0dc75280825d501671e44ce7ef31d9004674c49ea74cee9e27" {
			t.Fatal("host disagrees with guest source vector")
		}
		c := authorize(t, p)
		db := ledger(t, profileDir(t), c.evaluator.Anchor().Audience)
		c.enroll(t, db)
		_, ticket, err := snapshot.admit(ctx, db, c.evaluator, c.author, c.propose(t, p, 1))
		if err != nil || ticket == nil {
			t.Fatal(err)
		}
		// Simulate post-admission corruption inside the trusted controller.
		ticket.state.snapshot.files[index].Data[0] ^= 1
		if input, err := ticket.take(ctx, c.evaluator, env); !errors.Is(err, ErrInput) || input.payload != nil {
			t.Fatal("supplied unapproved public bytes", err)
		}
		if _, err := ticket.take(ctx, c.evaluator, env); !errors.Is(err, ErrConsumed) {
			t.Fatal("lost one-shot attempt", err)
		}
	}
}
