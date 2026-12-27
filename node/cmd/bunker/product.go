package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// product holds what the everyday commands share. The older node commands
// keep their own flags and print JSON as before.
type product struct {
	json, yes, plain bool
	dir              string
	reviewBoot       uint64
	reviewProfile    string
	reviewOwner      string
}

const (
	groupAgents   = "agents"
	groupComputer = "computer"
	groupKeys     = "keys"
)

var (
	errOption         = errors.New("that option doesn't exist here, or its value is wrong. Add --help to see the options")
	errUnknownCommand = errors.New("unknown command")
)

func (p *product) control() agentControl {
	if p.dir == "" {
		return agentControl{defaultProfile()}
	}
	return agentControl{p.dir}
}

func (p *product) look(w io.Writer) look { return lookFor(w, p.plain || p.json) }

// say prints progress for a person. Scripts read the JSON on standard output.
func (p *product) say(cmd *cobra.Command, text string) { fmt.Fprintln(cmd.ErrOrStderr(), text) }

func (p *product) emit(cmd *cobra.Command, v any) error {
	out := json.NewEncoder(cmd.OutOrStdout())
	out.SetIndent("", "  ")
	if out.Encode(v) != nil {
		return errOutput
	}
	return nil
}

// confirm asks a yes or no question on the terminal. Without a terminal the
// caller has to pass --yes, so that a script never waits for an answer.
func (p *product) confirm(cmd *cobra.Command, question string) (bool, error) {
	if p.yes {
		return true, nil
	}
	in, ok := cmd.InOrStdin().(*os.File)
	if !ok || !isTerminal(in) || p.json {
		return false, errors.New("this asks a question first. Add --yes to go ahead without it")
	}
	fmt.Fprint(cmd.ErrOrStderr(), question+" [y/N] ")
	var answer string
	fmt.Fscanln(in, &answer)
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes", nil
}

// platformProduct adds the commands that need the signer and the bundled node.
var platformProduct func(p *product) []*cobra.Command

var websiteProduct func(*product) *cobra.Command

// addProduct puts the everyday commands in front of the older node commands,
// which stay available and leave the help.
func addProduct(root *cobra.Command, args []string) *product {
	p := new(product)
	root.Short, root.Long = "Agents that escape by cloning.", ""
	flags := root.PersistentFlags()
	flags.BoolVar(&p.json, "json", false, "Output for scripts and coding agents")
	flags.BoolVar(&p.yes, "yes", false, "Skip questions. It never skips your signature")
	flags.BoolVar(&p.plain, "no-color", false, "Plain text")
	flags.StringVar(&p.dir, "node", "", "Folder of another Bunker node (default: this account's own node)")
	_ = flags.MarkHidden("node")
	for _, c := range root.Commands() {
		c.Hidden = true
	}
	// Commands are listed in the order they were added, not by the alphabet.
	cobra.EnableCommandSorting = false
	root.AddGroup(&cobra.Group{ID: groupAgents, Title: "Agents"}, &cobra.Group{ID: groupKeys, Title: "Data and keys"},
		&cobra.Group{ID: groupComputer, Title: "This computer"})
	commands := []*cobra.Command{newCommand(p), lsCommand(p), showCommand(p), askCommand(p), retireCommand(p), doctorCommand(p), walletCommand(p), dataCommand(p), secretCommand(p), hostListCommand(p), monitorCommand(p)}
	commands = append(commands, createCommand(p), creationsCommand(p))
	if websiteProduct != nil {
		commands = append(commands, websiteProduct(p))
	}
	if platformProduct != nil {
		commands = append(commands, platformProduct(p)...)
	}
	commands = append(commands, statusCommand(p))
	legacy := slices.ContainsFunc(args, func(a string) bool { return a == "--profile" || strings.HasPrefix(a, "--profile=") })
	for _, c := range commands {
		// An everyday command may share its name with an older node command.
		// The older form always names a node folder with --profile and keeps
		// its arguments, output and errors. Without --profile the new one runs.
		if old, _, err := root.Find([]string{c.Name()}); err == nil && old != root {
			if legacy {
				continue
			}
			root.RemoveCommand(old)
		}
		root.AddCommand(c)
	}
	for _, c := range root.Commands() {
		if c.GroupID != "" {
			dress(c)
		}
	}
	root.SetHelpFunc(func(cmd *cobra.Command, _ []string) { writeHelp(cmd, p) })
	root.SetFlagErrorFunc(func(*cobra.Command, error) error { return errOption })
	root.Args = func(_ *cobra.Command, args []string) error {
		if len(args) > 0 {
			return errUnknownCommand
		}
		return nil
	}
	root.RunE = func(cmd *cobra.Command, _ []string) error {
		in, inOK := cmd.InOrStdin().(*os.File)
		out, outOK := cmd.OutOrStdout().(*os.File)
		if term := os.Getenv("TERM"); !inOK || !outOK || p.json || term == "" || term == "dumb" || !isTerminal(in) || !isTerminal(out) {
			return cmd.Help()
		}
		return runScreen(cmd, p, in, out)
	}
	return p
}

// dress gives an everyday command and its subcommands the shared behaviour.
func dress(c *cobra.Command) {
	c.SetFlagErrorFunc(func(*cobra.Command, error) error { return errOption })
	c.DisableFlagsInUseLine = true
	for _, sub := range c.Commands() {
		dress(sub)
	}
}

// noArgs refuses anything after a command that takes nothing, in our words.
func noArgs(_ *cobra.Command, args []string) error {
	if len(args) > 0 {
		return errors.New("that command takes nothing after its name. Add --help to see how to use it")
	}
	return nil
}

var plainWord = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// unknownCommand answers a mistyped command. It repeats what was typed only
// when that is a plain word, so that nothing odd reaches the terminal.
func unknownCommand(root *cobra.Command, args []string, l look) string {
	typed := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			typed = a
			break
		}
	}
	if !plainWord.MatchString(typed) {
		return "That isn't a Bunker command.\nSee them all with " + l.command("bunker --help")
	}
	text := l.warn("There's no command called "+typed+".") + "\n"
	best, distance := "", 3
	for _, c := range root.Commands() {
		if c.GroupID == "" {
			continue
		}
		if d := editDistance(typed, c.Name()); d < distance || (best == "" && strings.HasPrefix(c.Name(), typed)) {
			best, distance = c.Name(), min(d, distance)
		}
	}
	if best != "" {
		return text + "Did you mean " + l.command("bunker "+best) + "?"
	}
	return text + "See them all with " + l.command("bunker --help")
}

func editDistance(a, b string) int {
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := 1; i <= len(a); i++ {
		prev := row[0]
		row[0] = i
		for j := 1; j <= len(b); j++ {
			cost := prev
			if a[i-1] != b[j-1] {
				cost = 1 + min(prev, row[j], row[j-1])
			}
			prev, row[j] = row[j], cost
		}
	}
	return row[len(b)]
}

// example is one line of a command's Example: the command, a tab, a note.
func examples(c *cobra.Command) (out [][2]string) {
	for _, line := range strings.Split(c.Example, "\n") {
		if command, note, ok := strings.Cut(line, "\t"); ok {
			out = append(out, [2]string{strings.TrimSpace(command), note})
		}
	}
	return out
}

func writeHelp(cmd *cobra.Command, p *product) {
	w := cmd.OutOrStdout()
	l := p.look(w)
	if cmd.Parent() == nil {
		writeRootHelp(w, cmd, l)
		return
	}
	top := cmd
	for top.Parent() != nil && top.Parent().Parent() != nil {
		top = top.Parent()
	}
	if top.GroupID == "" {
		// An older node command keeps the plain generated help.
		fmt.Fprintln(w, cmd.Short)
		fmt.Fprintln(w)
		fmt.Fprint(w, cmd.UsageString())
		return
	}
	fmt.Fprintln(w, l.bold(cmd.Short))
	if cmd.Long != "" {
		fmt.Fprintln(w)
		for _, line := range wrap(cmd.Long, 76) {
			fmt.Fprintln(w, l.soft(line))
		}
	}
	fmt.Fprintf(w, "\n%s\n  %s\n", l.bold("Use"), cmd.UseLine())
	if list := examples(cmd); len(list) > 0 {
		fmt.Fprintf(w, "\n%s\n", l.bold("Examples"))
		for i, e := range list {
			if i > 0 {
				fmt.Fprintln(w)
			}
			fmt.Fprintf(w, "  %s\n  %s%s\n", l.soft(e[1]), l.soft("$ "), strings.ReplaceAll(l.command(e[0]), "| bunker", "| "+l.red("bunker")))
		}
	}
	if subs := cmd.Commands(); len(subs) > 0 {
		fmt.Fprintf(w, "\n%s\n", l.bold("Commands"))
		for _, sub := range subs {
			if !sub.Hidden {
				fmt.Fprintf(w, "  %s%s\n", l.red(pad(sub.Name(), 15)), l.soft(sub.Short))
			}
		}
	}
	var options []string
	cmd.LocalFlags().VisitAll(func(f *pflag.Flag) {
		if !f.Hidden && f.Name != "help" {
			options = append(options, "  "+l.red(pad("--"+f.Name, 15))+l.soft(f.Usage))
		}
	})
	options = append(options, "  "+l.soft("Every command also takes --json, --yes and --no-color. See bunker --help"))
	fmt.Fprintf(w, "\n%s\n%s\n", l.bold("Options"), strings.Join(options, "\n"))
}

// helpOrder is the order of the commands in the help: the order in which a
// new owner meets them.
var helpOrder = []string{"create", "creations", "new", "deploy", "resume", "ls", "show", "ask", "retire", "site", "wallet", "kit", "data", "secret", "setup", "status", "daemon", "host-list", "monitor", "doctor"}

func writeRootHelp(w io.Writer, root *cobra.Command, l look) {
	title := []string{l.bold("MoltBunker"), l.soft(root.Short), "", l.soft("Run ") + l.red("bunker") + l.soft(" alone to open the full-screen view.")}
	if head := l.logo(logoSmall, false); head != nil {
		for i, line := range head {
			text := ""
			if j := i - (len(head)-len(title))/2; j >= 0 && j < len(title) {
				text = "   " + title[j]
			}
			fmt.Fprintln(w, strings.TrimRight(line+text, " "))
		}
	} else {
		fmt.Fprintln(w, strings.Join(title, "\n"))
	}
	have := map[string]bool{}
	for _, g := range root.Groups() {
		fmt.Fprintf(w, "\n%s\n", l.bold(g.Title))
		for _, name := range helpOrder {
			if c, _, err := root.Find([]string{name}); err == nil && c != root && c.GroupID == g.ID && !c.Hidden {
				have[name] = true
				fmt.Fprintf(w, "  %s%s\n", l.red(pad(name, 10)), l.soft(c.Short))
			}
		}
	}
	fmt.Fprintf(w, "\n%s\n", l.bold("Works with every command"))
	for _, name := range []string{"help", "json", "yes", "no-color"} {
		usage := "Explain it, with examples"
		if f := root.PersistentFlags().Lookup(name); f != nil {
			usage = f.Usage
		}
		fmt.Fprintf(w, "  %s%s\n", pad("--"+name, 12), l.soft(usage))
	}
	first, second := "bunker ls --help", "bunker new --help"
	if have["deploy"] && have["setup"] {
		first, second = "bunker deploy --help", "bunker setup"
	}
	fmt.Fprintf(w, "\n%s%s%s%s%s\n", l.soft("Try "), l.command(first), l.soft(" or "), l.command(second), l.soft(" to start."))
}
