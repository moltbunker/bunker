package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	pb "bunker.local/node/internal/rpc/controlv1"
)

func testKeys(t *testing.T, data string) *keyReader {
	t.Helper()
	in, out, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close() })
	_, err = out.WriteString(data)
	out.Close()
	if err != nil {
		t.Fatal(err)
	}
	return newKeyReader(t.Context(), in)
}

func TestScreenArrowKeys(t *testing.T) {
	// A single read can include several cursor keys, a function key with
	// a numeric parameter, and Escape followed immediately by another key.
	keys := testKeys(t, "\x1b[A\x1bOB\x1b[C\x1bOD\x1b[2~\x1b[1;5D\r\x1bq")
	for _, want := range []string{"up", "down", "right", "left", "left", "enter", "esc", "q"} {
		if got, err := keys.next(); err != nil || got != want {
			t.Fatalf("got %q, %v, want %q", got, err, want)
		}
	}
}

func TestScreenMovesBetweenViewsAndAgents(t *testing.T) {
	now := time.Now()
	s := screen{state: nodeView{Daemon: "on"}, asked: true, confirmed: now}
	for _, name := range []string{"a", "bb", "ccc"} {
		s.agents = append(s.agents, agent(name, pb.Agent_STATE_SERVING, time.Hour, now, pb.Clone_STATE_SERVING))
	}
	s.press("up")
	if got := s.body(now, 2); len(got) != 2 || !strings.HasPrefix(got[1], "▌ ccc") {
		t.Fatalf("selected row not visible after wrapping: %q", got)
	}
	s.press("enter")
	if !s.open {
		t.Fatal("Enter did not open the selected agent")
	}
	s.press("right")
	if s.tab != 1 || s.open {
		t.Fatal("Right did not switch out of agent details")
	}
	s.press("left")
	if s.tab != 0 || s.pick != [32]byte(s.agents[2].Id) {
		t.Fatal("Left did not restore the selection")
	}
	s.press("down")
	if s.pick != [32]byte(s.agents[0].Id) {
		t.Fatal("Down did not wrap to the first agent")
	}
}

func TestLanguageArrowKeys(t *testing.T) {
	for _, tc := range []struct{ keys, want string }{
		{"\r", "c"}, {"\x1b[B\x1bOB\r", "typescript"}, {"\x1b[A\r", "go"},
		{"5\r", "python"}, {"\x1b", ""}, {"\x04", ""}, {"0\r", ""}, {"", ""},
	} {
		var menu bytes.Buffer
		got, err := pickLanguage(testKeys(t, tc.keys), &menu, look{})
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("%q returned %q, %v, want %q", tc.keys, got, err, tc.want)
		}
		if !strings.Contains(menu.String(), "● C\n  ○ Rust") || strings.Contains(menu.String(), "1 C") {
			t.Fatalf("expected dots in the plain menu: %q", menu.String())
		}
	}
}
