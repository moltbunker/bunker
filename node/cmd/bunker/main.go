package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"bunker.local/node/internal/buildinfo"
)

func main() {
	root := buildinfo.Command("bunker", "Manage your local Bunker node")
	root.AddCommand(validateCommand(), verifyCommand(), verifyReleaseCommand(), verifyActivationCommand(), browsePublicCommand())
	root.AddCommand(agentsCommand())
	addControl(root)
	addBuild(root)
	p := addProduct(root, os.Args[1:])
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	_, err := root.ExecuteContextC(ctx)
	stop()
	if err != nil {
		text := err.Error()
		if errors.Is(err, errUnknownCommand) {
			text = unknownCommand(root, os.Args[1:], p.look(os.Stderr))
		}
		// A mistyped option can stop the reading of options before --json.
		var asked requestError
		said := map[string]string{"error": err.Error()}
		if errors.As(err, &asked) {
			said["request_id"] = asked.id
			text += "\nRequest ID: " + asked.id
		}
		if p.json || slices.Contains(os.Args[1:], "--json") {
			_ = json.NewEncoder(os.Stderr).Encode(said)
		} else {
			fmt.Fprintln(os.Stderr, text)
		}
		os.Exit(1)
	}
}
