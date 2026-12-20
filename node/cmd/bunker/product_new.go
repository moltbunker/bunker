package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/projects"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
)

// The order of the list a person chooses from.
var starterLanguages = []struct{ id, label, file string }{
	{"c", "C", "agent.c"}, {"rust", "Rust", "agent.rs"}, {"typescript", "TypeScript", "agent.ts"},
	{"javascript", "JavaScript", "agent.js"}, {"python", "Python", "agent.py"}, {"go", "Go, built with TinyGo", "agent.go"},
}

const projectFile = projects.ManifestFile

type project = projects.Manifest

func languageNames() string {
	names := make([]string, len(starterLanguages))
	for i, l := range starterLanguages {
		names[i] = l.id
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

// chooseLanguage asks on a terminal. A script has to name the language.
func (p *product) chooseLanguage(cmd *cobra.Command) (string, error) {
	in, ok := cmd.InOrStdin().(*os.File)
	out, terminal := cmd.ErrOrStderr().(*os.File)
	if !ok || !terminal || !isTerminal(out) || p.json || p.yes || os.Getenv("TERM") == "dumb" {
		return "", errors.New("choose a language with --lang: " + languageNames())
	}
	restore, err := rawMode(in)
	if err != nil {
		return "", errors.New("choose a language with --lang: " + languageNames())
	}
	defer restore()
	return pickLanguage(newKeyReader(cmd.Context(), in), out, p.look(out))
}

func pickLanguage(keys *keyReader, out io.Writer, l look) (string, error) {
	fmt.Fprintln(out, l.bold("Which language?"))
	at := 0
	for {
		var menu strings.Builder
		for i, lang := range starterLanguages {
			fmt.Fprintln(&menu, "  "+l.choice(lang.label, i == at))
		}
		menu.WriteString(l.soft("  ↑↓ move   enter choose   esc cancel"))
		if _, err := io.WriteString(out, menu.String()); err != nil {
			return "", errOutput
		}
		key, err := keys.next()
		if err != nil || key == "esc" || key == "q" || key == "eof" {
			fmt.Fprintln(out)
			return "", errors.New("cancelled. Nothing was made")
		}
		switch key {
		case "enter":
			fmt.Fprint(out, "\r\x1b[K")
			return starterLanguages[at].id, nil
		case "up":
			at = (at + len(starterLanguages) - 1) % len(starterLanguages)
		case "down":
			at = (at + 1) % len(starterLanguages)
		default:
			if len(key) == 1 && key[0] >= '0' && key[0] <= '9' {
				at = int(key[0]) - '1'
				if at < 0 || at >= len(starterLanguages) {
					fmt.Fprintln(out)
					return "", errors.New("nothing was made. Choose a language from the list")
				}
			}
		}
		fmt.Fprintf(out, "\r\x1b[%dA", len(starterLanguages))
	}
}

func newCommand(p *product) *cobra.Command {
	var lang, dir, id string
	cmd := &cobra.Command{Use: "new NAME", GroupID: groupAgents,
		Short:   "Start an agent from a template",
		Long:    "Asks the running node to make a folder with a small agent that already works: it answers with your text in capital letters. Pick the language you like, then change the code and its test.",
		Example: "bunker new prover\tAsk me which language to use\nbunker new prover --lang python\tStart in Python\nbunker new prover --lang rust --dir ~/agents\tPut the folder somewhere else",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 1 || !rpc.ValidAgentName(args[0]) {
				return errors.New("give the agent a name of lowercase letters, digits and dashes. For example: bunker new prover")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if lang == "" {
				var err error
				if lang, err = p.chooseLanguage(cmd); err != nil {
					return err
				}
			}
			var label string
			for _, l := range starterLanguages {
				if l.id == lang {
					label = l.label
				}
			}
			if label == "" {
				return errors.New("choose a language with --lang: " + languageNames())
			}
			if id != "" && !requestID.MatchString(id) {
				return errors.New("give --id a short request ID using letters, digits, dots, dashes or underscores")
			}
			parent, err := filepath.Abs(dir)
			if err != nil {
				return errors.New("cannot use that folder")
			}
			// Only expand the two system aliases used for temporary folders.
			// User-supplied links must still reach the node for rejection.
			if runtime.GOOS == "darwin" && (parent == "/tmp" || strings.HasPrefix(parent, "/tmp/") ||
				parent == "/var" || strings.HasPrefix(parent, "/var/")) {
				parent = "/private" + parent
			}
			q := &pb.CreateProjectRequest{Header: &pb.Header{}, Parent: parent, Name: args[0], Language: lang}
			if rpc.CheckProjectRequest(q) != nil {
				return errors.New("cannot use that folder")
			}
			node := p.control()
			if err := node.ensure(cmd.Context()); err != nil {
				return err
			}
			var made *pb.CreateProjectReply
			var code codes.Code
			err = node.call(cmd.Context(), func(ctx context.Context, client *api.Client) error {
				q.Header = client.Header(id)
				var e error
				made, e = client.CreateProject(ctx, q)
				code = status.Code(e)
				return e
			})
			if err != nil {
				switch code {
				case codes.Unimplemented:
					return errors.New("this node cannot create projects. Start a matching version of bunkerd with --agents")
				case codes.AlreadyExists:
					return errors.New("there is already something called " + args[0] + " there. Choose another name or --dir")
				case codes.FailedPrecondition:
					return errors.New("the node is unavailable for new projects")
				case codes.InvalidArgument:
					return errors.New("cannot make a folder there. Check --dir and avoid symbolic links")
				case codes.OutOfRange:
					return errors.New("the node has reached its project receipt limit")
				case codes.Aborted:
					return errors.New("the node cannot confirm the original request. Check the folder and --id")
				}
				return err
			}
			folder, file := made.Directory, made.Source
			if p.json {
				return p.emit(cmd, struct {
					Folder   string   `json:"folder"`
					Language string   `json:"language"`
					Files    []string `json:"files"`
				}{folder, lang, []string{file, projectFile}})
			}
			w := cmd.OutOrStdout()
			l := p.look(w)
			fmt.Fprintf(w, "%s\n\n", l.bold("Made "+args[0]+", a small agent in "+strings.Split(label, ",")[0]+"."))
			fmt.Fprintf(w, "  %s%s\n  %s%s\n\n", pad(file, 14), l.soft("the agent. It answers in capital letters"), pad(projectFile, 14), l.soft("its name and the test it must pass"))
			next := "bunker deploy " + shellPath(dir, args[0])
			if runtime.GOOS == "linux" {
				fmt.Fprintln(w, "Build the project with a trusted isolated builder. Linux checks a finished build against this project.")
				next += " --build BUILD_DIR --sha256 COMPONENT_SHA256 --receipt-sha256 RECEIPT_SHA256 --plan"
			}
			fmt.Fprintln(w, l.soft("Next: ")+l.command(next))
			return nil
		}}
	cmd.Flags().StringVar(&lang, "lang", "", languageNames())
	cmd.Flags().StringVar(&dir, "dir", "", "Where to put the folder (default: here)")
	cmd.Flags().StringVar(&id, "id", "", "Request ID to reuse for an identical retry")
	return cmd
}

// shellPath is the folder as the next command should name it.
func shellPath(dir, name string) string {
	if dir == "" {
		return "./" + name
	}
	return filepath.Join(dir, name)
}
