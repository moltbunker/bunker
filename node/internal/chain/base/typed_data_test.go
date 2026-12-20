package base

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestTypedData(t *testing.T) {
	cfg := fixtureConfig()
	cfg.Sponsor = hexID("7", 20)
	call := reserve()
	now := uint64(time.Now().Unix())
	q, err := BuildProposal(cfg, call, 7, 3, now+600)
	if err != nil {
		t.Fatal(err)
	}
	terms := fmt.Sprintf("Bunker-local-pay-v1:31337:%s:%s:%s:%s:%s:reserve:%s:%s:%s:%s:%s:%s:2:7:3:%d:%d",
		cfg.Payer, cfg.Genesis, cfg.Token, cfg.Escrow, cfg.Sponsor, call.ID, call.Release, cfg.Providers[0], cfg.Providers[1], cfg.Providers[2], cfg.HourlyPerSlot, now+600, now+150)
	auth, permit, err := TypedData(terms, call.Amount, q.Digest, q.PermitDigest)
	if err != nil {
		t.Fatal(err)
	}
	for i, data := range []json.RawMessage{auth, permit} {
		var doc struct {
			PrimaryType string
			Message     map[string]string
			Domain      struct {
				ChainID           uint64
				VerifyingContract string
			}
		}
		if json.Unmarshal(data, &doc) != nil || doc.Domain.ChainID != 31337 {
			t.Fatal("missing local typed domain")
		}
		if i == 0 && (doc.PrimaryType != "Sponsored" || doc.Domain.VerifyingContract != cfg.Escrow || doc.Message["sponsor"] != cfg.Sponsor || doc.Message["nonce"] != "7" || len(doc.Message["callHash"]) != 66) {
			t.Fatal("invalid sponsorship")
		}
		if i == 1 && (doc.PrimaryType != "Permit" || doc.Domain.VerifyingContract != cfg.Token || doc.Message["spender"] != cfg.Escrow || doc.Message["nonce"] != "3" || doc.Message["value"] != call.Amount) {
			t.Fatal("invalid permit")
		}
	}
	reject := func(text, amount, digest, permit string) {
		t.Helper()
		if a, b, err := TypedData(text, amount, digest, permit); err == nil || a != nil || b != nil {
			t.Fatal("released invalid documents")
		}
	}
	for _, change := range [][2]string{{"31337", "8453"}, {":reserve:", ":extend:"}, {":2:7:", ":02:7:"}, {":2:7:", ":8785:7:"}, {cfg.Sponsor, cfg.Token}, {cfg.Providers[2], hexID("8", 20)}, {fmt.Sprint(now + 150), "1"}} {
		reject(strings.Replace(terms, change[0], change[1], 1), call.Amount, q.Digest, q.PermitDigest)
	}
	reject(terms, "1", q.Digest, q.PermitDigest)
	reject(terms, call.Amount, q.PermitDigest, q.Digest)
	reject(terms, call.Amount, q.Digest, "")
}
