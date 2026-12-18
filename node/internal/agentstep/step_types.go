// Package agentstep checks what an agent built for interface 0.2 asks for.
// The guest is untrusted. A step is accepted or refused as a whole, before any
// of it is carried out.
package agentstep

// Limits that no grant can raise. The Rust worker enforces the same numbers.
const (
	MaxSteps        = 24
	MaxAsks         = 16
	MaxActions      = 64
	MaxStepBytes    = 7 << 20 // everything one step returns, names included
	MaxMemoBytes    = 1 << 20
	MaxReplyBytes   = 2 << 20
	MaxValueBytes   = 1 << 20
	MaxPartBytes    = 2 << 20
	MaxFileParts    = 50 // 100 MiB
	MaxReadBytes    = 2 << 20
	MaxListEntries  = 100
	MaxNameBytes    = 256
	MaxPathBytes    = 2048
	MaxHeaders      = 32
	MaxHeaderBytes  = 8 << 10
	MaxWebBodyBytes = 1 << 20
	MaxTurns        = 64
	MaxOutputTokens = 32768
	MaxPayloadBytes = 1 << 20
	MaxTimers       = 16
	MinTimerSeconds = 60
	MaxTimerSeconds = 30 * 24 * 60 * 60
)

type (
	// Step is exactly one of Pause and Done.
	Step struct {
		Pause *Pause
		Done  *Decision
	}
	Pause struct {
		Asks []Ask
		Memo []byte
	}
	// Ask has exactly one field set.
	Ask struct {
		GetValue   *string
		ListValues *Listing
		ReadFile   *FileRange
		ListFiles  *Listing
		StagePart  []byte // nil when absent. An empty part is refused
		Fetch      *WebRequest
		Infer      *ModelRequest
	}
	Listing struct {
		Prefix, After string
		Limit         uint32
	}
	FileRange struct {
		Name   string
		Offset uint64
		Length uint32
	}
	Header     struct{ Name, Value string }
	WebRequest struct {
		Site, Method, Path string
		Headers            []Header
		Body               []byte
		MaxBytes           uint32
	}
	Turn         struct{ Role, Text string }
	ModelRequest struct {
		Model           string
		Turns           []Turn
		MaxOutputTokens uint32
	}

	Decision struct {
		Reply   *Reply
		Actions []Action
	}
	Reply struct {
		Payload []byte
		Web     *WebReply
	}
	WebReply struct {
		Status  uint16
		Headers []Header
	}
	// Action has exactly one field set.
	Action struct {
		PutValue    *ValueWrite
		DeleteValue *string
		PutFile     *FileWrite
		DeleteFile  *string
		SetTimer    *Timer
		CancelTimer *string
		Command     *Command
	}
	ValueWrite struct {
		Key     string
		Data    []byte
		Readers string
	}
	FileWrite struct {
		Name, MediaType string
		Parts           []string
		Readers         string
	}
	Timer struct {
		Name          string
		DelaySeconds  uint32
		RepeatSeconds *uint32
		Payload       []byte
	}
	Command struct {
		Kind, Binding string
		Payload       []byte
	}
)

// Grants holds what the owner signed for this agent, already narrowed by the
// release, the tier and the node. The zero value allows only a reply.
type Grants struct {
	Steps    uint32 // calls for one event. 0 and 1 mean the agent may not pause
	Values   *Store
	Files    *Store
	Sites    []Site
	Models   []Model
	Timers   *Timers
	Commands []Binding
	// Writer is true on the one clone that acts. A clone that stands by may
	// read saved data and reply. Anything else goes to the acting clone.
	Writer bool
}

// Store allows reading and writing the agent's own saved data.
type Store struct {
	Publish bool // may save something that anyone can read
}

// Site is one allowed origin. The daemon keeps the address and any secret.
type Site struct {
	Name    string
	Methods []string
	Paths   []string // allowed path prefixes, each ending in a slash
}

type Model struct {
	Name            string
	MaxOutputTokens uint32
}

type Timers struct {
	Count      uint32
	MinSeconds uint32
}

type Binding struct {
	Kind, Name   string
	PayloadBytes uint32
}

// State is what the daemon already knows about this event and agent.
type State struct {
	Step   uint32          // 0 for the first step
	Parts  map[string]bool // parts staged by this event and not yet used
	Timers map[string]bool // names of timers that are set
}
