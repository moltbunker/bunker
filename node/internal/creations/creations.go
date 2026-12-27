// Package creations stores unsigned public drafts and reads the local
// launch catalog. It never authenticates, signs, or submits transactions.
package creations

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

type Request struct {
	Version     int    `json:"version"`
	Action      string `json:"action"`
	Agent       string `json:"agent,omitempty"`
	Name        string `json:"name,omitempty"`
	Symbol      string `json:"symbol,omitempty"`
	Category    string `json:"category,omitempty"`
	Description string `json:"description,omitempty"`
	ID          string `json:"id,omitempty"`
	Account     string `json:"account,omitempty"`
	PoolID      string `json:"poolId,omitempty"`
}

type Result struct {
	Version    int      `json:"version"`
	Action     string   `json:"action"`
	Drafts     []Draft  `json:"drafts,omitempty"`
	Markets    []Market `json:"markets,omitempty"`
	Events     []Event  `json:"events,omitempty"`
	ReviewURL  string   `json:"reviewUrl,omitempty"`
	ChainID    int      `json:"chainId,omitempty"`
	Origin     string   `json:"origin,omitempty"`
	Deployment string   `json:"deployment,omitempty"`
	Account    string   `json:"account,omitempty"`
	AgentID    string   `json:"agentId,omitempty"`
	Status     string   `json:"status,omitempty"`
	Token      string   `json:"token,omitempty"`
	PoolID     string   `json:"poolId,omitempty"`
}

type Draft struct {
	ID          string `json:"id"`
	Agent       string `json:"agent,omitempty"`
	Name        string `json:"name"`
	Symbol      string `json:"symbol"`
	Category    string `json:"category"`
	Description string `json:"description"`
	CreatedAt   int64  `json:"createdAt"`
}

type Market struct {
	PoolID    string `json:"poolId"`
	AgentID   string `json:"agentId"`
	Name      string `json:"name"`
	Symbol    string `json:"symbol"`
	Creator   string `json:"creator"`
	Token     string `json:"token"`
	Earned    string `json:"earned"`
	Claimed   string `json:"claimed"`
	Claimable string `json:"claimable"`
}

type Event struct {
	Kind  string `json:"kind"`
	Hash  string `json:"hash"`
	Block int64  `json:"block"`
	Time  int64  `json:"time"`
}

var (
	errInput       = errors.New("invalid Creations request. Check the action and its public fields")
	errCatalog     = errors.New("launch catalog is incomplete, inconsistent or stale. Refresh before reviewing")
	label          = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	ticker         = regexp.MustCompile(`^[A-Z][A-Z0-9]{1,9}$`)
	words          = regexp.MustCompile(`[^a-z0-9]+`)
	idPattern      = regexp.MustCompile(`^[a-f0-9]{32}$`)
	addressPattern = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)
	hashPattern    = regexp.MustCompile(`^0x[0-9a-fA-F]{64}$`)
)

func address(v string) bool { return addressPattern.MatchString(v) && strings.Trim(v[2:], "0") != "" }
func digest(v string) bool  { return hashPattern.MatchString(v) && strings.Trim(v[2:], "0") != "" }

type contextKey int

const (
	actorKey contextKey = iota
	homeKey
)

// WithActor partitions assistant drafts. A namespace is not proof of identity.
func WithActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorKey, actor)
}

// WithHome lets a native adapter supply the OS account home independently of its environment.
func WithHome(ctx context.Context, home string) context.Context {
	return context.WithValue(ctx, homeKey, home)
}

func fieldOK(action, field string) bool {
	if field == "version" || field == "action" {
		return true
	}
	switch action {
	case "prepare":
		return field == "agent" || field == "name" || field == "symbol" || field == "category" || field == "description"
	case "resume", "discard":
		return field == "id"
	case "launch", "launch_status":
		return field == "id" || field == "account"
	case "list", "earnings", "activity":
		return field == "account"
	case "claim":
		return field == "account" || field == "poolId"
	}
	return false
}

// Decode requires a single flat object. Reject ambiguous case variants,
// duplicate keys, nulls and extra fields even when their values are empty.
func Decode(in io.Reader) (Request, error) {
	const maxBytes = 8192
	data, err := io.ReadAll(io.LimitReader(in, maxBytes+1))
	if err != nil || len(data) > maxBytes || !utf8.Valid(data) {
		return Request{}, errInput
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return Request{}, errInput
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		k, ok := t.(string)
		if err != nil || !ok || seen[k] {
			return Request{}, errInput
		}
		seen[k] = true
		v, err := dec.Token()
		if err != nil {
			return Request{}, errInput
		}
		if _, str := v.(string); !str && k != "version" {
			return Request{}, errInput
		}
	}
	var r Request
	if json.Unmarshal(data, &r) != nil {
		return Request{}, errInput
	}
	for k := range seen {
		if !fieldOK(r.Action, k) {
			return Request{}, errInput
		}
	}
	return r, r.validate()
}

func reserved(v string) bool {
	folded := strings.Map(func(r rune) rune {
		if unicode.IsMark(r) {
			return -1
		}
		switch r {
		case '0':
			return 'o'
		case '3':
			return 'e'
		}
		return unicode.ToLower(r)
	}, norm.NFKD.String(v))
	parts := words.Split(folded, -1)
	compact := strings.Join(parts, "")
	if strings.Contains(compact, "bunker") || strings.Contains(compact, "molt") {
		return true
	}
	for _, part := range append(parts, compact) {
		switch part {
		case "bnkr", "bnk", "mbk", "mbdev", "mb":
			return true
		}
	}
	return false
}

func plain(v string, limit int) bool {
	return len(v) <= limit && utf8.ValidString(v) && !strings.ContainsFunc(v, func(r rune) bool {
		return r == '<' || r == '>' || r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
	})
}

func (r Request) validate() error {
	if r.Version != 1 {
		return errInput
	}
	for k, v := range map[string]string{"agent": r.Agent, "name": r.Name, "symbol": r.Symbol, "category": r.Category, "description": r.Description, "id": r.ID, "account": r.Account, "poolId": r.PoolID} {
		if v != "" && !fieldOK(r.Action, k) {
			return errInput
		}
	}
	switch r.Action {
	case "prepare":
		if r.Agent != "" && !label.MatchString(r.Agent) {
			return errors.New("choose a local agent label with 1–63 lowercase letters, digits or dashes")
		}
		if !plain(r.Name, 48) || r.Name == "" || strings.TrimSpace(r.Name) != r.Name || !plain(r.Description, 1000) {
			return errors.New("use a public name of 1–48 bytes and up to 1000 bytes of plain description")
		}
		if !ticker.MatchString(r.Symbol) {
			return errors.New("use 2–10 uppercase letters or digits for the symbol, starting with a letter")
		}
		if reserved(r.Name) || reserved(r.Symbol) || r.Symbol == "WETH" || r.Symbol == "ETH" || r.Symbol == "USDC" {
			return errors.New("choose an unreserved name and symbol")
		}
		switch r.Category {
		case "", "Creative", "Development", "Research", "Monitoring", "Other":
		default:
			return errInput
		}
	case "drafts", "launcher":
	case "launch", "launch_status":
		if !idPattern.MatchString(r.ID) || !address(r.Account) {
			return errors.New("choose a draft ID and the intended public issuer address")
		}
	case "resume", "discard":
		if !idPattern.MatchString(r.ID) {
			return errors.New("choose a draft ID from creations drafts")
		}
	case "list", "earnings", "activity", "claim":
		if !address(r.Account) {
			return errors.New("supply a public wallet address with --account")
		}
		if r.Action == "claim" && !digest(r.PoolID) {
			return errors.New("choose a pool ID from creations earnings")
		}
	default:
		return errInput
	}
	return nil
}

func Run(ctx context.Context, r Request) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if err := r.validate(); err != nil {
		return Result{}, err
	}
	origin := "http://127.0.0.1:4350"
	switch os.Getenv("BUNKER_CREATIONS_PORT") {
	case "", "4350":
	case "4310":
		origin = "http://127.0.0.1:4310"
	case "14310":
		origin = "http://127.0.0.1:14310"
	default:
		return Result{}, errors.New("unsupported local launch port")
	}
	out := Result{Version: 1, Action: r.Action}
	var err error
	switch r.Action {
	case "prepare", "resume", "drafts", "discard":
		err = localDrafts(ctx, r, origin, &out)
	case "launcher", "launch", "launch_status":
		err = direct(ctx, r, &out)
	default:
		err = readCatalog(ctx, r, origin, &out)
	}
	if err != nil {
		return Result{}, err
	}
	if data, e := json.Marshal(out); e != nil || len(data) > 512<<10 {
		return Result{}, errors.New("Creations result exceeds the client size limit")
	}
	return out, nil
}
