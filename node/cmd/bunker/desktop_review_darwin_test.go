//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"errors"
	"testing"

	"github.com/spf13/cobra"
)

func TestDesktopReviewRequiresPrivateEndpoint(t *testing.T) {
	for _, path := range []string{"", "/tmp/review.sock", "/private/tmp/other/review.sock",
		"/private/tmp/bnk-review-mock/../review.sock", "/private/tmp/bnk-review-mock/unexpected"} {
		if err := reviewTerminal(context.Background(), path); !errors.Is(err, errReview) {
			t.Fatal("accepted invalid endpoint")
		}
	}
}

func TestDesktopReviewRequiresBoundRequest(t *testing.T) {
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	for _, req := range []desktopReview{
		{Action: "discover", Profile: "/private/tmp/unused"},
		{Action: "secret-set", Vault: "owner.vault"},
		{Action: "kit-restore", Vault: "/private/tmp/other.vault"},
		{Action: "wallet-sign", Vault: "/private/tmp/../owner.vault"},
		{Action: "list", Vault: "/private/tmp/owner.vault", Profile: "relative", Generation: 1, ProfileID: "test"},
	} {
		if err := req.run(cmd); !errors.Is(err, errReview) {
			t.Fatal("accepted invalid review")
		}
	}
}
