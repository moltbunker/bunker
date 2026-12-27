package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"

	"bunker.local/node/internal/creations"
	"github.com/spf13/cobra"
)

var creationChoices = []string{"New agent", "Create website", "Draft token", "Drafts", "My tokens", "Earnings", "Activity", "Review claim", "Launch on Base Sepolia", "Launch status"}

func createMenu(cmd *cobra.Command, p *product, in, out *os.File) error {
	restore, err := rawMode(in)
	if err != nil {
		return cmd.Help()
	}
	at, err := pickCreation(newKeyReader(cmd.Context(), in), out, p.look(out))
	restore()
	if err != nil || at < 0 {
		return err
	}
	return creationPrompt(cmd, p, in, out, at)
}

func pickCreation(keys *keyReader, out *os.File, l look) (int, error) {
	at := 0
	fmt.Fprintln(out, l.bold("Creations"))
	for {
		for i, item := range creationChoices {
			fmt.Fprintln(out, "  "+l.choice(item, i == at))
		}
		fmt.Fprint(out, l.soft("  ↑↓ move   enter choose   esc cancel"))
		key, err := keys.next()
		fmt.Fprintln(out)
		if err != nil {
			return -1, err
		}
		switch key {
		case "esc", "q", "eof":
			return -1, nil
		case "enter":
			return at, nil
		case "up":
			at = (at + len(creationChoices) - 1) % len(creationChoices)
		case "down":
			at = (at + 1) % len(creationChoices)
		}
		fmt.Fprintf(out, "\r\x1b[%dA", len(creationChoices)+1)
	}
}

func creationPrompt(parent *cobra.Command, p *product, in, out *os.File, at int) error {
	reader := bufio.NewReader(&controlStdin{parent.Context(), in})
	var err error
	ask := func(label string) string {
		if err != nil {
			return ""
		}
		fmt.Fprint(out, label+"  ")
		line, readErr := reader.ReadSlice('\n')
		err = readErr
		return strings.TrimSpace(string(line))
	}
	var args []string
	switch at {
	case 0:
		args = []string{"agent", "--", ask("Agent name")}
	case 1:
		folder := ask("Website folder")
		args = []string{"website", "--out", ask("New package folder"), "--", folder}
	case 2:
		args = []string{"token", "--name", ask("Token name"), "--symbol", ask("Symbol")}
		if label := ask("Local agent label (optional)"); label != "" {
			args = append(args, "--agent", label)
		}
	case 3:
		if e := runCreation(parent, p, creations.Request{Version: 1, Action: "drafts"}, ""); e != nil {
			return e
		}
		id := ask("Draft ID to resume (return to finish)")
		if id == "" {
			return nil
		}
		return runCreation(parent, p, creations.Request{Version: 1, Action: "resume", ID: id}, "")
	case 8, 9:
		r := creations.Request{Version: 1, Action: []string{"launch", "launch_status"}[at-8], ID: ask("Draft ID"), Account: ask("Public issuer address")}
		if err != nil {
			return err
		}
		return runCreation(parent, p, r, "")
	case 4, 5, 6, 7:
		r := creations.Request{Version: 1, Action: []string{"list", "earnings", "activity", "claim"}[at-4], Account: ask("Public wallet address")}
		if at == 7 {
			r.PoolID = ask("Pool ID")
		}
		if err != nil {
			return err
		}
		return runCreation(parent, p, r, "")
	default:
		return errors.New("unknown creation")
	}
	if err != nil {
		return err
	}
	next := createCommand(p)
	next.SetContext(parent.Context())
	next.SetIn(in)
	next.SetOut(parent.OutOrStdout())
	next.SetErr(out)
	next.SetArgs(args)
	next.SilenceUsage = true
	next.SilenceErrors = true
	return next.Execute()
}
