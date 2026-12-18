package agentstep

import (
	"errors"
	"slices"
	"strings"
	"unicode/utf8"
)

var (
	// ErrMalformed means the guest broke the rules of the interface.
	ErrMalformed = errors.New("agent step is malformed")
	// ErrLimit means a step is larger than the interface allows.
	ErrLimit = errors.New("agent step is over a limit")
	// ErrDenied means the owner didn't allow something in the step.
	ErrDenied = errors.New("agent asked for something that isn't allowed")
)

// Check accepts a step or refuses all of it. Limits that depend on time or
// money, such as storage left and daily spending, belong to the daemon part
// that does the work. It reports them to the agent as trouble.
func Check(step Step, g Grants, s State) error {
	if err := Shape(step); err != nil {
		return err
	}
	if step.Pause != nil {
		// The last allowed step must be a decision.
		if uint64(s.Step)+1 >= uint64(min(g.Steps, MaxSteps)) {
			return ErrDenied
		}
		for _, ask := range step.Pause.Asks {
			if !g.allowsAsk(ask) {
				return ErrDenied
			}
		}
		return nil
	}
	return g.allowsActions(step.Done.Actions, s)
}

func (g Grants) allowsAsk(a Ask) bool {
	switch {
	case a.GetValue != nil, a.ListValues != nil:
		return g.Values != nil
	case a.ReadFile != nil, a.ListFiles != nil:
		return g.Files != nil
	case a.StagePart != nil:
		return g.Files != nil && g.Writer
	case a.Fetch != nil:
		return g.Writer && every(g.Sites, func(s Site) (bool, bool) {
			return s.Name == a.Fetch.Site, s.allows(*a.Fetch)
		})
	case a.Infer != nil:
		return g.Writer && every(g.Models, func(m Model) (bool, bool) {
			return m.Name == a.Infer.Model, a.Infer.MaxOutputTokens <= m.MaxOutputTokens
		})
	}
	return false
}

// every needs at least one grant with the right name. If a name is there more
// than once, all of its grants must agree, so adding one can only narrow.
func every[T any](grants []T, check func(T) (named, ok bool)) bool {
	found := false
	for _, g := range grants {
		named, ok := check(g)
		if named && !ok {
			return false
		}
		found = found || named
	}
	return found
}

func (s Site) allows(r WebRequest) bool {
	path, _, _ := strings.Cut(r.Path, "?")
	return slices.Contains(s.Methods, r.Method) && slices.ContainsFunc(s.Paths, func(prefix string) bool {
		return strings.HasSuffix(prefix, "/") && strings.HasPrefix(path, prefix)
	})
}

func (g Grants) allowsActions(actions []Action, s State) error {
	if len(actions) > 0 && !g.Writer {
		return ErrDenied
	}
	used := map[string]bool{}
	added := map[string]bool{}
	timers := map[string]bool{}
	for name, set := range s.Timers {
		if set {
			timers[name] = true
		}
	}
	for _, a := range actions {
		ok := false
		switch {
		case a.PutValue != nil:
			ok = g.Values.allows(a.PutValue.Readers)
		case a.DeleteValue != nil:
			ok = g.Values != nil
		case a.PutFile != nil:
			ok = g.Files.allows(a.PutFile.Readers)
			for _, part := range a.PutFile.Parts {
				// A part belongs to this event and goes into one file.
				ok = ok && s.Parts[part] && !used[part]
				used[part] = true
			}
		case a.DeleteFile != nil:
			ok = g.Files != nil
		case a.SetTimer != nil:
			t := a.SetTimer
			timers[t.Name], added[t.Name] = true, !s.Timers[t.Name]
			ok = g.Timers != nil && t.DelaySeconds >= g.Timers.MinSeconds &&
				(t.RepeatSeconds == nil || *t.RepeatSeconds >= g.Timers.MinSeconds)
		case a.CancelTimer != nil:
			delete(timers, *a.CancelTimer)
			delete(added, *a.CancelTimer)
			ok = g.Timers != nil
		case a.Command != nil:
			ok = every(g.Commands, func(b Binding) (bool, bool) {
				return b.Kind == a.Command.Kind && b.Name == a.Command.Binding,
					uint64(len(a.Command.Payload)) <= uint64(b.PayloadBytes)
			})
		}
		if !ok {
			return ErrDenied
		}
	}
	// The owner may have lowered the count since. Timers that are already set
	// may stay, but then no new one fits.
	news := false
	for _, isNew := range added {
		news = news || isNew
	}
	if news && len(timers) > int(min(g.Timers.Count, MaxTimers)) {
		return ErrDenied
	}
	return nil
}

func (s *Store) allows(readers string) bool {
	return s != nil && (readers == "owner" || s.Publish)
}

// Shape checks form and size without knowing the grants.
func Shape(step Step) error {
	if (step.Pause == nil) == (step.Done == nil) {
		return ErrMalformed
	}
	c := checker{left: MaxStepBytes}
	if p := step.Pause; p != nil {
		if len(p.Asks) == 0 {
			return ErrMalformed
		}
		c.atMost(len(p.Asks), MaxAsks)
		c.bytes(len(p.Memo), MaxMemoBytes)
		for _, a := range p.Asks {
			c.ask(a)
		}
		return c.err
	}
	d := step.Done
	c.atMost(len(d.Actions), MaxActions)
	if d.Reply != nil {
		c.bytes(len(d.Reply.Payload), MaxReplyBytes)
		if w := d.Reply.Web; w != nil {
			c.must(w.Status >= 200 && w.Status <= 599)
			c.headers(w.Headers, replyOnly)
		}
	}
	for _, a := range d.Actions {
		c.action(a)
	}
	return c.err
}

// checker keeps the first problem it finds and the bytes left in the step.
type checker struct {
	left int
	err  error
}

func (c *checker) fail(err error) {
	if c.err == nil {
		c.err = err
	}
}

func (c *checker) must(ok bool) {
	if !ok {
		c.fail(ErrMalformed)
	}
}

func (c *checker) atMost(n, limit int) {
	if n > limit {
		c.fail(ErrLimit)
	}
}

func (c *checker) bytes(n, limit int) {
	c.atMost(n, limit)
	c.atMost(n, c.left)
	c.left -= min(n, c.left)
}

func (c *checker) ask(a Ask) {
	set := 0
	if a.GetValue != nil {
		set++
		c.name(*a.GetValue)
	}
	for _, l := range []*Listing{a.ListValues, a.ListFiles} {
		if l != nil {
			set++
			c.prefix(l.Prefix)
			if l.After != "" {
				c.name(l.After)
			}
			c.must(l.Limit > 0)
			c.atMost(int(min(l.Limit, MaxListEntries+1)), MaxListEntries)
		}
	}
	if r := a.ReadFile; r != nil {
		set++
		c.name(r.Name)
		c.must(r.Length > 0 && r.Offset+uint64(r.Length) >= r.Offset)
		c.atMost(int(min(r.Length, MaxReadBytes+1)), MaxReadBytes)
	}
	if a.StagePart != nil {
		set++
		c.must(len(a.StagePart) > 0)
		c.bytes(len(a.StagePart), MaxPartBytes)
	}
	if r := a.Fetch; r != nil {
		set++
		c.binding(r.Site)
		c.must(slices.Contains(methods, r.Method))
		c.path(r.Path)
		c.headers(r.Headers, requestOnly)
		c.must(len(r.Body) == 0 || r.Method != "get" && r.Method != "head")
		c.bytes(len(r.Body), MaxWebBodyBytes)
		c.must(r.MaxBytes > 0)
		c.atMost(int(min(r.MaxBytes, MaxReadBytes+1)), MaxReadBytes)
	}
	if r := a.Infer; r != nil {
		set++
		c.binding(r.Model)
		c.must(len(r.Turns) > 0 && r.MaxOutputTokens > 0)
		c.atMost(len(r.Turns), MaxTurns)
		c.atMost(int(min(r.MaxOutputTokens, MaxOutputTokens+1)), MaxOutputTokens)
		for _, t := range r.Turns {
			c.must(slices.Contains(roles, t.Role) && utf8.ValidString(t.Text))
			c.bytes(len(t.Text), MaxStepBytes)
		}
	}
	c.must(set == 1)
}

func (c *checker) action(a Action) {
	set := 0
	if v := a.PutValue; v != nil {
		set++
		c.name(v.Key)
		c.readers(v.Readers)
		c.bytes(len(v.Data), MaxValueBytes)
	}
	for _, name := range []*string{a.DeleteValue, a.DeleteFile} {
		if name != nil {
			set++
			c.name(*name)
		}
	}
	if f := a.PutFile; f != nil {
		set++
		c.name(f.Name)
		c.readers(f.Readers)
		c.must(mediaType(f.MediaType) && len(f.Parts) > 0)
		c.bytes(len(f.MediaType), MaxNameBytes)
		c.atMost(len(f.Parts), MaxFileParts)
		for _, part := range f.Parts {
			c.name(part)
		}
	}
	if t := a.SetTimer; t != nil {
		set++
		c.binding(t.Name)
		c.seconds(t.DelaySeconds)
		if t.RepeatSeconds != nil {
			c.seconds(*t.RepeatSeconds)
		}
		c.bytes(len(t.Payload), MaxPayloadBytes)
	}
	if a.CancelTimer != nil {
		set++
		c.binding(*a.CancelTimer)
	}
	if cmd := a.Command; cmd != nil {
		set++
		c.must(slices.Contains(commands, cmd.Kind))
		c.binding(cmd.Binding)
		c.bytes(len(cmd.Payload), MaxPayloadBytes)
	}
	c.must(set == 1)
}

var (
	methods  = []string{"get", "head", "post", "put", "patch", "delete"}
	roles    = []string{"instructions", "user", "agent"}
	commands = []string{"send", "tool", "build", "propose-release", "start-service"}

	// The daemon or the gateway sets these. An agent can't.
	everywhere  = []string{"connection", "content-length", "host", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade"}
	requestOnly = []string{"authorization", "cookie", "expect", "forwarded", "origin", "referer", "via",
		// Some servers let these replace the method or path we checked.
		"x-http-method", "x-http-method-override", "x-method-override", "x-original-uri", "x-original-url", "x-rewrite-url"}
	replyOnly = []string{"alt-svc", "public-key-pins", "server", "strict-transport-security"}
)

func (c *checker) seconds(v uint32) {
	c.must(v >= MinTimerSeconds)
	c.atMost(int(min(v, MaxTimerSeconds+1)), MaxTimerSeconds)
}

func (c *checker) readers(v string) { c.must(v == "owner" || v == "anyone") }

// name is a key or a file name: letters, numbers and . _ : - in parts divided
// by single slashes. No part may be "." or "..".
func (c *checker) name(v string) {
	c.characters(v)
	c.parts(v)
}

// prefix is the start of a name. Only its last part may be unfinished.
func (c *checker) prefix(v string) {
	c.characters(v)
	if i := strings.LastIndexByte(v, '/'); i >= 0 {
		c.parts(v[:i])
	}
}

func (c *checker) parts(v string) {
	for part := range strings.SplitSeq(v, "/") {
		c.must(part != "" && part != "." && part != "..")
	}
}

func (c *checker) characters(v string) {
	c.bytes(len(v), MaxNameBytes)
	for i := range len(v) {
		c.must(alphanumeric(v[i]) || strings.IndexByte("._:-/", v[i]) >= 0)
	}
}

// binding is a short name that the owner chose: a-z, 0-9 and dashes.
func (c *checker) binding(v string) {
	c.bytes(len(v), MaxNameBytes)
	c.must(len(v) >= 1 && len(v) <= 63 && v[0] >= 'a' && v[0] <= 'z')
	for i := range len(v) {
		c.must(v[i] >= 'a' && v[i] <= 'z' || v[i] >= '0' && v[i] <= '9' || v[i] == '-')
	}
}

// path refuses anything that another program could read as a different path:
// dot segments, double slashes, and encoded forms of . / \ % ; or zero.
func (c *checker) path(v string) {
	c.bytes(len(v), MaxPathBytes)
	c.must(strings.HasPrefix(v, "/"))
	for i := range len(v) {
		c.must(v[i] > ' ' && v[i] < 0x7f && v[i] != '#' && v[i] != '\\')
	}
	path, _, _ := strings.Cut(v, "?")
	lower := strings.ToLower(path)
	for _, bad := range []string{"//", "%2e", "%2f", "%5c", "%25", "%3b", "%00", "%c0", "%c1"} {
		c.must(!strings.Contains(lower, bad))
	}
	// Refuse %u002e and other forms that only some servers decode.
	for i := range len(path) {
		c.must(path[i] != '%' || i+2 < len(path) && hexDigit(path[i+1]) && hexDigit(path[i+2]))
	}
	for part := range strings.SplitSeq(path, "/") {
		part, _, _ = strings.Cut(part, ";") // some servers drop what follows
		c.must(part != "." && part != "..")
	}
}

func (c *checker) headers(list []Header, also []string) {
	c.atMost(len(list), MaxHeaders)
	size := 0
	for _, h := range list {
		size += len(h.Name) + len(h.Value)
		c.must(h.Name != "" && !slices.Contains(everywhere, h.Name) && !slices.Contains(also, h.Name) &&
			!strings.HasPrefix(h.Name, "proxy-") && !strings.HasPrefix(h.Name, "x-forwarded-") &&
			!strings.HasPrefix(h.Name, "x-bunker-"))
		for i := range len(h.Name) {
			b := h.Name[i]
			c.must(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-')
		}
		for i := range len(h.Value) {
			c.must(h.Value[i] >= ' ' && h.Value[i] < 0x7f)
		}
	}
	c.bytes(size, MaxHeaderBytes)
}

func alphanumeric(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

func hexDigit(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
}

// mediaType accepts type/subtype with an optional "; charset=utf-8".
func mediaType(v string) bool {
	v = strings.TrimSuffix(v, "; charset=utf-8")
	kind, sub, ok := strings.Cut(v, "/")
	valid := func(s string) bool {
		for i := range len(s) {
			if !alphanumeric(s[i]) && strings.IndexByte("+.-", s[i]) < 0 {
				return false
			}
		}
		return s != ""
	}
	return ok && valid(kind) && valid(sub)
}
