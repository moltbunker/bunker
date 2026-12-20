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

// Only the packaged Mac CLI supplies the foreground review transport.
var terminalReview func(context.Context, string) error

func main() {
	if len(os.Args) == 3 && os.Args[1] == "--desktop-review" && terminalReview != nil {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err := terminalReview(ctx, os.Args[2])
		stop()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Bunker could not confirm the action. Check its status before trying again.")
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "Return to Bunker to see the result.")
		return
	}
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
