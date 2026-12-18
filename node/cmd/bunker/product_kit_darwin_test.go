package main

import (
	"context"
	"os"
	"strings"
	"testing"

	pb "bunker.local/node/internal/rpc/controlv1"
)

func TestRecoveryKitRequiresForegroundInput(t *testing.T) {
	in, out, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	defer out.Close()
	original, bootstrap := os.Stdin, bootstrapNode
	defer func() { os.Stdin, bootstrapNode = original, bootstrap }()
	os.Stdin = in
	bootstrapNode = func(context.Context, string) error { t.Fatal("started a node without a terminal"); return nil }
	c := agentControl{dir: t.TempDir()}
	for _, action := range []pb.RecoveryKitRequest_Action{pb.RecoveryKitRequest_ACTION_MAKE, pb.RecoveryKitRequest_ACTION_CHECK, pb.RecoveryKitRequest_ACTION_RESTORE} {
		if key, err := c.kitSigner(t.Context(), action, ""); err == nil || !strings.Contains(err.Error(), "foreground terminal") || key != "" {
			t.Fatal("pipe accepted", err)
		}
	}
}
