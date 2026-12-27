package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"bunker.local/node/internal/buildinfo"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
)

// screen is the full-screen view that bunker opens without a command. It only
// reads: choosing a creation exits the dashboard before starting the prompt.
type screen struct {
	p        *product
	l        look
	out      *os.File
	tab      int
	creation int
	pick     [32]byte // the selected agent
	open     bool     // its detail is shown
	keys     bool     // the list of keys is shown
	shut     bool     // the eyes of the logo are closed

	asked     bool // the node has been asked at least once
	state     nodeView
	agents    []*pb.Agent
	confirmed time.Time // when the node last answered
	machine   []check
}

type polled struct {
	state   nodeView
	agents  []*pb.Agent
	machine []check
	err     error
}

// rawMode hands over single keys without echo. Ctrl+C still ends the view.
func rawMode(f *os.File) (restore func(), err error) {
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return nil, err
	}
	raw := *old
	raw.Lflag &^= unix.ICANON | unix.ECHO
	raw.Iflag &^= unix.IXON | unix.ICRNL
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, &raw); err != nil {
		return nil, err
	}
	return func() { _ = unix.IoctlSetTermios(fd, ioctlSetTermios, old) }, nil
}

// A read can contain part of an arrow sequence or several keys at once.
type keyReader struct {
	in *controlStdin
	r  *bufio.Reader
}

func newKeyReader(ctx context.Context, file *os.File) *keyReader {
	in := &controlStdin{ctx, file}
	return &keyReader{in, bufio.NewReader(in)}
}

func (k *keyReader) next() (string, error) {
	for {
		b, err := k.r.ReadByte()
		if err != nil {
			return "", err
		}
		switch b {
		case '\x1b':
			if key := k.escape(); key != "" {
				return key, nil
			}
		case 'k':
			return "up", nil
		case 'j':
			return "down", nil
		case '\r', '\n':
			return "enter", nil
		case '\x03', '\x04':
			return "eof", nil
		default:
			if b >= ' ' && b < 0x7f {
				return string(b), nil
			}
		}
	}
}

// Escape alone means back. Allow a short gap for the rest of a terminal
// sequence, including both normal (CSI) and application (SS3) cursor keys.
func (k *keyReader) escape() string {
	ctx := k.in.ctx
	next, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	k.in.ctx = next
	defer func() {
		cancel()
		k.in.ctx = ctx
	}()
	b, err := k.r.ReadByte()
	if err != nil {
		return "esc"
	}
	if b != '[' && b != 'O' {
		_ = k.r.UnreadByte()
		return "esc"
	}
	for {
		b, err = k.r.ReadByte()
		if err != nil {
			return ""
		}
		switch b {
		case 'A':
			return "up"
		case 'B':
			return "down"
		case 'C':
			return "right"
		case 'D':
			return "left"
		}
		// Consume parameters through the final byte, so a function key
		// such as ESC [ 2 ~ cannot select a numbered shortcut.
		if b < 0x20 || b >= 0x40 {
			return ""
		}
	}
}

func (l look) choice(label string, selected bool) string {
	if selected {
		return l.red("● " + label)
	}
	return l.soft("○ " + label)
}

func runScreen(cmd *cobra.Command, p *product, in, out *os.File) error {
	selected := -1
	if err := showScreen(cmd, p, in, out, &selected); err != nil || selected < 0 {
		return err
	}
	return creationPrompt(cmd, p, in, out, selected)
}

func showScreen(cmd *cobra.Command, p *product, in, out *os.File, selected *int) error {
	restore, err := rawMode(in)
	if err != nil {
		return cmd.Help()
	}
	s := &screen{p: p, l: p.look(out), out: out}
	fmt.Fprint(out, "\x1b[?1049h\x1b[?25l\x1b[?7l")
	defer func() {
		fmt.Fprint(out, "\x1b[?7h\x1b[?25h\x1b[?1049l")
		restore()
	}()
	ctx, cancel := context.WithCancel(cmd.Context())
	keys := make(chan string)
	// Restore canonical input only after the key reader has stopped.
	defer func() {
		cancel()
		for range keys {
		}
	}()
	go func() {
		defer close(keys)
		input := newKeyReader(ctx, in)
		for {
			key, err := input.next()
			if err != nil {
				return
			}
			select {
			case keys <- key:
			case <-ctx.Done():
				return
			}
		}
	}()
	results := make(chan polled, 1)
	wantMachine := make(chan bool, 1)
	go func() {
		machine := false
		for {
			var r polled
			r.state, r.agents, r.err = p.nodeState(ctx, time.Now())
			if machine {
				r.machine = p.checks(ctx)
			}
			select {
			case results <- r:
			case <-ctx.Done():
				return
			}
			select {
			case machine = <-wantMachine:
			case <-time.After(2 * time.Second):
			case <-ctx.Done():
				return
			}
		}
	}()
	blink := make(chan bool)
	if s.l.pixels != 0 {
		go func() {
			pause := func(d time.Duration, shut bool) bool {
				select {
				case <-time.After(d):
				case <-ctx.Done():
					return false
				}
				select {
				case blink <- shut:
					return true
				case <-ctx.Done():
					return false
				}
			}
			for {
				ok := pause(2600*time.Millisecond+rand.N(2600*time.Millisecond), true) && pause(140*time.Millisecond, false)
				if ok && rand.Float64() < 0.35 {
					ok = pause(300*time.Millisecond, true) && pause(140*time.Millisecond, false)
				}
				if !ok {
					return
				}
			}
		}()
	}
	resized := make(chan os.Signal, 1)
	signal.Notify(resized, syscall.SIGWINCH)
	defer signal.Stop(resized)

	s.splash()
	opening := time.After(900 * time.Millisecond)
	clock := time.NewTicker(time.Second)
	defer clock.Stop()
	started := false
	for {
		if started {
			s.draw()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-opening:
			started = true
		case <-clock.C:
		case <-resized:
			if !started {
				s.splash()
			}
		case s.shut = <-blink:
		case r := <-results:
			s.asked = true
			if r.err == nil && r.state.Daemon == "on" {
				s.state, s.agents, s.confirmed = r.state, r.agents, time.Now()
			} else {
				s.state.Daemon = "off"
			}
			if r.machine != nil {
				s.machine = r.machine
			}
		case key, ok := <-keys:
			if !ok {
				return nil
			}
			started = true
			if key == "enter" && s.tab == 2 && !s.keys {
				*selected = s.creation
				return nil
			}
			if s.press(key) {
				return nil
			}
			// A burst of arrows may change views while a poll is running.
			// Keep only the latest request for the next poll.
			select {
			case <-wantMachine:
			default:
			}
			wantMachine <- s.tab == 1
		}
	}
}

func (s *screen) size() (width, height int) {
	if ws, err := unix.IoctlGetWinsize(int(s.out.Fd()), unix.TIOCGWINSZ); err == nil && ws.Col > 0 && ws.Row > 0 {
		return int(ws.Col), int(ws.Row)
	}
	return 80, 24
}

// press handles one key and reports whether the view should close.
func (s *screen) press(key string) (quit bool) {
	list := s.listed()
	at := 0
	for i, a := range list {
		if [32]byte(a.Id) == s.pick {
			at = i
		}
	}
	switch key {
	case "q", "eof":
		return true
	case "esc":
		switch {
		case s.keys:
			s.keys = false
		case s.open:
			s.open = false
		default:
			return true
		}
	case "?":
		s.keys = !s.keys
	case "c":
		s.tab, s.open, s.keys = 2, false, false
	case "1", "2", "3":
		s.tab, s.open, s.keys = int(key[0]-'1'), false, false
	case "left", "right":
		step := 1
		if key == "left" {
			step = -1
		}
		s.tab, s.open, s.keys = (s.tab+step+3)%3, false, false
	case "up", "down":
		if s.tab == 2 && !s.keys {
			step := 1
			if key == "up" {
				step = -1
			}
			s.creation = (s.creation + len(creationChoices) + step) % len(creationChoices)
		}
		if s.tab == 0 && !s.open && !s.keys && len(list) > 0 {
			if key == "up" {
				at = (at + len(list) - 1) % len(list)
			} else {
				at = (at + 1) % len(list)
			}
			s.pick = [32]byte(list[at].Id)
		}
	case "enter":
		if s.tab == 0 && !s.keys && len(list) > 0 {
			s.pick, s.open = [32]byte(list[at].Id), true
		}
	}
	return false
}

// listed leaves out agents that ran out of runtime, as bunker ls does.
func (s *screen) listed() (out []*pb.Agent) {
	for _, a := range s.agents {
		if a.State != pb.Agent_STATE_EXPIRED {
			out = append(out, a)
		}
	}
	return out
}

func (s *screen) splash() {
	head := s.l.logo(logoLarge, false)
	wide := 48
	if head == nil {
		head, wide = s.l.plainLogo(), 50
	}
	width, height := s.size()
	var b strings.Builder
	b.WriteString("\x1b[H\x1b[2J")
	if width >= wide && height >= len(head) {
		b.WriteString(strings.Repeat("\r\n", (height-len(head))/2))
		for _, line := range head {
			b.WriteString(strings.Repeat(" ", (width-wide)/2) + line + "\r\n")
		}
	}
	fmt.Fprint(s.out, b.String())
}

// top is the story in a few lines. With the node off, or silent for a while,
// it never says that anything is alive: it says what was last confirmed.
// fresh reports whether the node answered within the last few seconds.
func (s *screen) fresh(now time.Time) bool {
	return s.state.Daemon == "on" && now.Sub(s.confirmed) < 10*time.Second
}

func (s *screen) top(now time.Time) []string {
	l := s.l
	fresh := s.fresh(now)
	switch {
	case !s.asked:
		return []string{l.bold("Asking the Bunker node…")}
	case !fresh && s.confirmed.IsZero():
		return []string{l.bold("The Bunker node is off."), l.soft("Nothing can be confirmed while it is off."), l.soft(startHint)}
	case !fresh:
		// What it said when it last answered, never as if it were true now.
		last := s.state
		last.Daemon = "on"
		return []string{l.warn("▲ The Bunker node isn't answering."),
			l.soft("Last confirmed at " + s.confirmed.Format("15:04:05") + ": " + headline(last)), l.soft(startHint)}
	}
	lines := []string{l.bold(headline(s.state))}
	if s.state.ClonesTotal > 0 {
		lines = append(lines, l.soft(fmt.Sprintf("%d of %d clones alive at their last check.", s.state.ClonesAlive, s.state.ClonesTotal)))
	}
	for i, note := range s.state.NeedsYou {
		if i == 3 {
			lines = append(lines, l.warn(fmt.Sprintf("▲ and %d more. See them with bunker status", len(s.state.NeedsYou)-3)))
			break
		}
		lines = append(lines, l.warn("▲ "+note))
	}
	return lines
}

func (s *screen) body(now time.Time, rows int) []string {
	l := s.l
	if s.keys {
		lines := []string{l.bold("Keys"), ""}
		for _, k := range [][2]string{{"← →", "Switch view"}, {"↑ ↓", "Select a row"}, {"c", "Creations"}, {"Enter", "Open"}, {"Esc", "Back"}, {"q", "Close. Your agents keep running"}} {
			lines = append(lines, "  "+l.red(pad(k[0], 10))+l.soft(k[1]))
		}
		return lines
	}
	if s.tab == 2 {
		var lines []string
		start := max(0, s.creation-max(1, rows)+1)
		for i := start; i < len(creationChoices) && len(lines) < rows; i++ {
			lines = append(lines, "  "+l.choice(creationChoices[i], i == s.creation))
		}
		return lines
	}
	if s.tab == 1 {
		var lines []string
		if s.machine == nil {
			return []string{l.soft("Checking this computer…")}
		}
		for _, c := range s.machine {
			line := "● " + pad(c.Name, 12) + c.Text
			if !c.OK {
				line = l.warn("▲ " + pad(c.Name, 12) + c.Text)
			}
			lines = append(lines, "  "+line)
		}
		lines = append(lines, "")
		if s.fresh(now) {
			lines = append(lines, "  "+l.soft(pad("Agents", 14))+fmt.Sprintf("%d of the %d that fit here", len(s.agents), rpc.MaxAgents))
		}
		return append(lines, "  "+l.soft(pad("Version", 14))+buildinfo.Version)
	}
	if !s.fresh(now) {
		if !s.asked {
			return nil
		}
		return []string{l.soft("Your agents show here again when the node answers.")}
	}
	list := s.listed()
	if len(list) == 0 {
		return []string{"No agents yet.", l.soft("Make one with ") + l.command("bunker new NAME") + l.soft(", then ") + l.command("bunker deploy ./NAME")}
	}
	at := 0
	for i, a := range list {
		if [32]byte(a.Id) == s.pick {
			at = i
		}
	}
	if s.open {
		var b bytes.Buffer
		writeDetail(&b, l, list[at], now)
		return strings.Split(strings.TrimRight(b.String(), "\n"), "\n")
	}
	width := 0
	for _, a := range list {
		width = max(width, len(a.Name))
	}
	var lines []string
	for i, a := range list {
		mark, name := "  ", pad(a.Name, width+3)
		if i == at {
			mark, name = l.red("▌ "), l.bold(name)
		}
		alive := aliveClones(a)
		left, low := runtimeLeft(a, now)
		if left = pad(left+" left", 22); low && a.State != pb.Agent_STATE_STOPPED {
			left = l.warn(left)
		}
		lines = append(lines, mark+name+l.dots(alive, len(a.Clones))+pad(fmt.Sprintf("  %d of %d", alive, len(a.Clones)), 15-len(a.Clones))+left+l.soft(agentWords(a)))
	}
	// Keep the selection visible when the list is taller than the window.
	return lines[max(0, at+1-max(1, rows)):]
}

func (s *screen) draw() {
	l := s.l
	now := time.Now()
	width, height := s.size()
	var lines []string
	top := s.top(now)
	if head := l.logo(logoSmall, s.shut); head != nil && width >= 72 && height >= 22 {
		for i, line := range head {
			text := ""
			if j := i - (len(head)-len(top)+1)/2; j >= 0 && j < len(top) {
				text = top[j]
			}
			lines = append(lines, line+"    "+text)
		}
	} else {
		lines = append(lines, top...)
	}
	lines = append(lines, "")
	tabs := l.choice("Agents", s.tab == 0) + "    " + l.choice("This computer", s.tab == 1) + "    " + l.choice("Creations", s.tab == 2)
	lines = append(lines, tabs, "")
	lines = append(lines, s.body(now, height-2-len(lines))...)
	var b strings.Builder
	b.WriteString("\x1b[H")
	for i, line := range lines {
		if i >= height-2 {
			break
		}
		b.WriteString(line + "\x1b[K\r\n")
	}
	b.WriteString("\x1b[J")
	foot := ""
	for _, k := range [][2]string{{"←→", "view"}, {"↑↓", "move"}, {"enter", "open"}, {"esc", "back"}, {"?", "keys"}, {"q", "close"}} {
		foot += l.red(k[0]) + " " + l.soft(k[1]) + "   "
	}
	fmt.Fprintf(&b, "\x1b[%d;1H%s\x1b[K", height, foot)
	fmt.Fprint(s.out, b.String())
}
