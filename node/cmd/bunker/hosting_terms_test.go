package main

import (
	"strings"
	"testing"

	pb "bunker.local/node/internal/rpc/controlv1"
)

func TestHostingPreview(t *testing.T) {
	r := &pb.DeploymentTermsReply{LocalEvm: true, Sponsored: true, PricePerSlotWei: "100000000000000000000", Seconds: 31 * 86400}
	price, err := hostingCost(r, hostingHours(r))
	if err != nil || !strings.Contains(price, "216000 test BUNKER for 720 hours across 3 slots (sponsored gas") {
		t.Fatal(price, err)
	}
	r.Sponsored, r.PricePerSlotWei, r.Seconds = false, "1", 7200
	price, err = hostingCost(r, hostingHours(r))
	if err != nil || !strings.Contains(price, "0.000000000000000003 test BUNKER for 1 hour across") {
		t.Fatal(price, err)
	}
	for _, rate := range []string{"0", "-1", "1.0", "01", strings.Repeat("9", 77)} {
		r.PricePerSlotWei = rate
		if _, err := hostingCost(r, 1); err == nil {
			t.Fatal("invalid or overflowing price")
		}
	}
	r.PricePerSlotWei = "1"
	for _, hours := range []int{0, 2, 8785} {
		if _, err := hostingCost(r, hours); err == nil {
			t.Fatal("term with no room to activate")
		}
	}
}
