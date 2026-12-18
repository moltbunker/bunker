package agentstep

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// These types read tests/fixtures/agent-steps.json. Data fields hold sizes.
type (
	fixture struct {
		Limits map[string]uint64
		Grants map[string]struct {
			Steps         uint32
			Values, Files *struct{ Publish bool }
			Sites         []Site
			Models        []struct {
				Name            string
				MaxOutputTokens uint32 `json:"max_output_tokens"`
			}
			Timers *struct {
				Count      uint32
				MinSeconds uint32 `json:"min_seconds"`
			}
			Commands []struct {
				Kind, Name   string
				PayloadBytes uint32 `json:"payload_bytes"`
			}
			Writer bool
		}
		Cases []struct {
			Name, Shape, Check, Grants string
			Step                       fileStep
			State                      struct {
				Step          uint32
				Parts, Timers []string
			}
		}
		About string
	}
	fileStep struct {
		Pause *struct {
			Asks []fileAsk
			Memo int
		}
		Done *struct {
			Reply *struct {
				Payload int
				Web     *struct {
					Status  uint16
					Headers [][2]string
				}
			}
			Actions []fileAction
		}
	}
	fileAsk struct {
		Times      *int
		GetValue   *string  `json:"get-value"`
		ListValues *Listing `json:"list-values"`
		ListFiles  *Listing `json:"list-files"`
		ReadFile   *struct {
			Name   string
			Offset uint64
			Length uint32
		} `json:"read-file"`
		StagePart *int `json:"stage-part"`
		Fetch     *struct {
			Site, Method, Path string
			Headers            [][2]string
			Body               int
			MaxBytes           uint32 `json:"max_bytes"`
		}
		Infer *struct {
			Model           string
			Turns           [][2]string
			MaxOutputTokens uint32 `json:"max_output_tokens"`
		}
	}
	fileAction struct {
		Times    *int
		PutValue *struct {
			Key, Readers string
			Data         int
		} `json:"put-value"`
		DeleteValue *string `json:"delete-value"`
		PutFile     *struct {
			Name, Readers string
			MediaType     string `json:"media_type"`
			Parts         []string
		} `json:"put-file"`
		DeleteFile *string `json:"delete-file"`
		SetTimer   *struct {
			Name          string
			DelaySeconds  uint32  `json:"delay_seconds"`
			RepeatSeconds *uint32 `json:"repeat_seconds"`
			Payload       int
		} `json:"set-timer"`
		CancelTimer *string `json:"cancel-timer"`
		Command     *struct {
			Kind, Binding string
			Payload       int
		}
	}
)

var repeated = regexp.MustCompile(`\{a\*(\d+)\}`)

func text(v string) string {
	return repeated.ReplaceAllStringFunc(v, func(m string) string {
		n, _ := strconv.Atoi(m[3 : len(m)-1])
		return strings.Repeat("a", n)
	})
}

func textOrNil(v *string) *string {
	if v == nil {
		return nil
	}
	s := text(*v)
	return &s
}

func headers(list [][2]string) (out []Header) {
	for _, h := range list {
		out = append(out, Header{text(h[0]), text(h[1])})
	}
	return out
}

func times(n *int) int {
	if n == nil {
		return 1
	}
	return *n
}

func (f fileStep) step() (s Step) {
	if f.Pause != nil {
		s.Pause = &Pause{Memo: make([]byte, f.Pause.Memo)}
		for _, a := range f.Pause.Asks {
			ask := Ask{GetValue: textOrNil(a.GetValue), ListValues: a.ListValues, ListFiles: a.ListFiles}
			if a.ReadFile != nil {
				ask.ReadFile = &FileRange{a.ReadFile.Name, a.ReadFile.Offset, a.ReadFile.Length}
			}
			if a.StagePart != nil {
				ask.StagePart = make([]byte, *a.StagePart)
			}
			if r := a.Fetch; r != nil {
				ask.Fetch = &WebRequest{r.Site, r.Method, text(r.Path), headers(r.Headers), make([]byte, r.Body), r.MaxBytes}
			}
			if r := a.Infer; r != nil {
				ask.Infer = &ModelRequest{Model: r.Model, MaxOutputTokens: r.MaxOutputTokens}
				for _, turn := range r.Turns {
					ask.Infer.Turns = append(ask.Infer.Turns, Turn{turn[0], text(turn[1])})
				}
			}
			for range times(a.Times) {
				s.Pause.Asks = append(s.Pause.Asks, ask)
			}
		}
	}
	if f.Done != nil {
		s.Done = &Decision{}
		if r := f.Done.Reply; r != nil {
			s.Done.Reply = &Reply{Payload: make([]byte, r.Payload)}
			if r.Web != nil {
				s.Done.Reply.Web = &WebReply{r.Web.Status, headers(r.Web.Headers)}
			}
		}
		for _, a := range f.Done.Actions {
			act := Action{DeleteValue: a.DeleteValue, DeleteFile: a.DeleteFile, CancelTimer: a.CancelTimer}
			if v := a.PutValue; v != nil {
				act.PutValue = &ValueWrite{v.Key, make([]byte, v.Data), v.Readers}
			}
			if v := a.PutFile; v != nil {
				act.PutFile = &FileWrite{v.Name, v.MediaType, v.Parts, v.Readers}
			}
			if v := a.SetTimer; v != nil {
				act.SetTimer = &Timer{v.Name, v.DelaySeconds, v.RepeatSeconds, make([]byte, v.Payload)}
			}
			if v := a.Command; v != nil {
				act.Command = &Command{v.Kind, v.Binding, make([]byte, v.Payload)}
			}
			for range times(a.Times) {
				s.Done.Actions = append(s.Done.Actions, act)
			}
		}
	}
	return s
}

func load(t *testing.T) (f fixture) {
	t.Helper()
	raw, err := os.ReadFile("../../../tests/fixtures/agent-steps.json")
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f fixture) grants(name string) (g Grants) {
	in := f.Grants[name]
	g.Steps, g.Writer, g.Sites = in.Steps, in.Writer, in.Sites
	if in.Values != nil {
		g.Values = &Store{in.Values.Publish}
	}
	if in.Files != nil {
		g.Files = &Store{in.Files.Publish}
	}
	for _, m := range in.Models {
		g.Models = append(g.Models, Model{m.Name, m.MaxOutputTokens})
	}
	if in.Timers != nil {
		g.Timers = &Timers{in.Timers.Count, in.Timers.MinSeconds}
	}
	for _, c := range in.Commands {
		g.Commands = append(g.Commands, Binding{c.Kind, c.Name, c.PayloadBytes})
	}
	return g
}

var results = map[string]error{"ok": nil, "malformed": ErrMalformed, "limit": ErrLimit, "denied": ErrDenied}

func TestSharedSteps(t *testing.T) {
	f := load(t)
	if len(f.Cases) < 100 {
		t.Fatalf("only %d cases", len(f.Cases))
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			shape, known := results[c.Shape]
			check, also := results[c.Check]
			grants := c.Grants
			if grants == "" {
				grants = "full"
			}
			if _, ok := f.Grants[grants]; !known || !also || !ok {
				t.Fatal("the case names an unknown result or grant")
			}
			step := c.Step.step()
			if err := Shape(step); !errors.Is(err, shape) {
				t.Errorf("shape got %v, want %v", err, shape)
			}
			s := State{Step: c.State.Step, Parts: map[string]bool{}, Timers: map[string]bool{}}
			for _, p := range c.State.Parts {
				s.Parts[p] = true
			}
			for _, n := range c.State.Timers {
				s.Timers[n] = true
			}
			if err := Check(step, f.grants(grants), s); !errors.Is(err, check) {
				t.Errorf("check got %v, want %v", err, check)
			}
			// With no grants, only a plain decision may pass.
			if err := Check(step, Grants{}, s); err == nil && (step.Done == nil || len(step.Done.Actions) > 0) {
				t.Error("an agent with no grants was allowed to act")
			}
		})
	}
}

func TestSharedLimits(t *testing.T) {
	want := map[string]uint64{
		"steps": MaxSteps, "asks": MaxAsks, "actions": MaxActions, "step_bytes": MaxStepBytes,
		"memo_bytes": MaxMemoBytes, "reply_bytes": MaxReplyBytes, "value_bytes": MaxValueBytes,
		"part_bytes": MaxPartBytes, "file_parts": MaxFileParts, "read_bytes": MaxReadBytes,
		"list_entries": MaxListEntries, "name_bytes": MaxNameBytes, "path_bytes": MaxPathBytes,
		"headers": MaxHeaders, "header_bytes": MaxHeaderBytes, "web_body_bytes": MaxWebBodyBytes,
		"turns": MaxTurns, "output_tokens": MaxOutputTokens, "payload_bytes": MaxPayloadBytes,
		"timers": MaxTimers, "min_timer_seconds": MinTimerSeconds, "max_timer_seconds": MaxTimerSeconds,
	}
	got := load(t).Limits
	if len(got) != len(want) {
		t.Fatalf("the file has %d limits, the code has %d", len(got), len(want))
	}
	for name, v := range want {
		if got[name] != v {
			t.Errorf("%s is %d in the file and %d in the code", name, got[name], v)
		}
	}
}
