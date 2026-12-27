// Package creations prepares public drafts and reads a public creator catalog
// through the operator's installed CLI. Review links never authorize a payment.
package creations

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

type Action string

const (
	Prepare      Action = "prepare"
	Drafts       Action = "drafts"
	Resume       Action = "resume"
	List         Action = "list"
	Earnings     Action = "earnings"
	Activity     Action = "activity"
	Claim        Action = "claim"
	Launch       Action = "launch"
	LaunchStatus Action = "launch_status"
	profile      Action = "launcher"
)

// Request holds only public fields. The CLI supplies the draft namespace.
type Request struct {
	Action      Action `json:"action"`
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
	Action     Action   `json:"action"`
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

// Market amounts are exact BUNKER decimals. Keep them as strings.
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
	ErrInvalid     = errors.New("invalid Creations request or CLI settings")
	ErrUnavailable = errors.New("Creations request unavailable")
	ErrProtocol    = errors.New("unexpected Creations reply")
	address        = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)
	digest         = regexp.MustCompile(`^0x[0-9a-fA-F]{64}$`)
	draftID        = regexp.MustCompile(`^[0-9a-f]{32}$`)
	secureOrigin   = regexp.MustCompile(`^https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	amount         = regexp.MustCompile(`^[0-9]{1,32}(\.[0-9]{1,18})?$`)
)

func nonzero(s string, pattern *regexp.Regexp) bool {
	return pattern.MatchString(s) && strings.Trim(s[2:], "0") != ""
}

func (q Request) valid() bool {
	// Restrict the action *before* invoking the CLI. Keep manual draft deletion
	// and any future operations outside this client until explicitly supported.
	switch q.Action {
	case Prepare:
		return q.Name != "" && q.Symbol != "" && q.Account == "" && q.PoolID == "" && q.ID == "" &&
			utf8.ValidString(q.Name+q.Symbol+q.Agent+q.Description+q.Category)
	case Drafts:
		return q == Request{Action: Drafts}
	case Resume:
		return q == Request{Action: Resume, ID: q.ID} && draftID.MatchString(q.ID)
	case Launch, LaunchStatus:
		return q == Request{Action: q.Action, ID: q.ID, Account: q.Account} && draftID.MatchString(q.ID) && nonzero(q.Account, address)
	case List, Earnings, Activity:
		return q == Request{Action: q.Action, Account: q.Account} && nonzero(q.Account, address)
	case Claim:
		return q == Request{Action: Claim, Account: q.Account, PoolID: q.PoolID} && nonzero(q.Account, address) && nonzero(q.PoolID, digest)
	}
	return false
}

func (r Result) matches(q Request, port string) bool {
	if r.ChainID != 0 || r.Origin+r.Deployment+r.Account+r.AgentID+r.Status+r.Token+r.PoolID != "" {
		return false
	}
	if r.Version != 1 || r.Action != q.Action || len(r.Drafts) > 100 || len(r.Markets) > 1000 || len(r.Events) > 100 {
		return false
	}
	for _, d := range r.Drafts {
		if !draftID.MatchString(d.ID) || d.CreatedAt <= 0 || d.Name == "" || d.Symbol == "" {
			return false
		}
	}
	for _, m := range r.Markets {
		if !strings.EqualFold(q.Account, m.Creator) || !nonzero(m.Token, address) || !nonzero(m.PoolID, digest) || !nonzero(m.AgentID, digest) ||
			!amount.MatchString(m.Earned) || !amount.MatchString(m.Claimed) || !amount.MatchString(m.Claimable) {
			return false
		}
	}
	for _, e := range r.Events {
		if e.Kind == "" || !nonzero(e.Hash, digest) || e.Block < 0 || e.Time <= 0 {
			return false
		}
	}
	origin := "http://127.0.0.1:" + port
	if q.Action != Prepare && q.Action != Resume && q.Action != Claim && r.ReviewURL != "" {
		return false
	}
	switch q.Action {
	case Prepare, Resume:
		if len(r.Drafts) != 1 || len(r.Markets)+len(r.Events) != 0 || !strings.HasPrefix(r.ReviewURL, origin+"/#/create?draft=") {
			return false
		}
		d := r.Drafts[0]
		if q.Action == Resume {
			return d.ID == q.ID
		}
		if q.Category == "" {
			q.Category = "Other"
		}
		return d.Agent == q.Agent && d.Name == q.Name && d.Symbol == q.Symbol && d.Description == q.Description && d.Category == q.Category
	case Drafts:
		return len(r.Markets)+len(r.Events) == 0
	case Activity:
		return len(r.Drafts)+len(r.Markets) == 0
	case Claim:
		if len(r.Drafts)+len(r.Events) != 0 || len(r.Markets) != 1 {
			return false
		}
		m := r.Markets[0]
		return strings.EqualFold(m.PoolID, q.PoolID) && strings.Trim(m.Claimable, "0.") != "" &&
			r.ReviewURL == origin+"/#/admin/"+m.PoolID+"/fees"
	default:
		return len(r.Drafts)+len(r.Events) == 0
	}
}

func (r Result) matchesLaunch(q Request, pin Result) bool {
	if r.Version != 1 || r.Action != q.Action || r.ChainID != 84532 || r.Origin != "" ||
		r.Deployment != pin.Deployment || r.Account != strings.ToLower(q.Account) || !nonzero(r.AgentID, digest) ||
		len(r.Drafts) != 1 || len(r.Markets)+len(r.Events) != 0 {
		return false
	}
	d := r.Drafts[0]
	if d.ID != q.ID || d.CreatedAt <= 0 || d.Name == "" || d.Symbol == "" {
		return false
	}
	if q.Action == LaunchStatus {
		return r.ReviewURL == "" && ((r.Status == "not_found" && r.Token+r.PoolID == "") ||
			((r.Status == "recent" || r.Status == "finalized") && nonzero(r.Token, address) && nonzero(r.PoolID, digest)))
	}
	data, _ := json.Marshal(struct {
		Version    int    `json:"version"`
		ChainID    int    `json:"chainId"`
		Deployment string `json:"deployment"`
		Name       string `json:"name"`
		Symbol     string `json:"symbol"`
		Account    string `json:"account"`
	}{3, 84532, pin.Deployment, d.Name, d.Symbol, r.Account})
	return r.Status+r.Token+r.PoolID == "" && r.ReviewURL == pin.Origin+"/#/create?draft="+base64.RawURLEncoding.EncodeToString(data)
}

type Client struct {
	// Binary is an absolute path selected by the operator.
	Binary string
}

// Request uses a single deadline without automatic retries. After a lost
// prepare reply, check Drafts before trying again.
func (c Client) Request(ctx context.Context, q Request) (Result, error) {
	home, err := os.UserHomeDir()
	port := os.Getenv("BUNKER_CREATIONS_PORT")
	if port == "" {
		port = "4350"
	}
	if err != nil || !filepath.IsAbs(home) || !filepath.IsAbs(c.Binary) || filepath.Clean(c.Binary) != c.Binary || c.Binary == "/" ||
		(port != "4350" && port != "4310" && port != "14310") || !q.valid() {
		return Result{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	env := []string{"HOME=" + home, "BUNKER_CREATIONS_PORT=" + port}
	if q.Action == Launch || q.Action == LaunchStatus {
		origin, deployment := os.Getenv("BUNKER_CREATIONS_ORIGIN"), os.Getenv("BUNKER_CREATIONS_DEPLOYMENT")
		env = append(env, "BUNKER_CREATIONS_ORIGIN="+origin, "BUNKER_CREATIONS_DEPLOYMENT="+deployment)
		pin, err := c.call(ctx, Request{Action: profile}, env)
		if err != nil {
			return Result{}, err
		}
		if pin.Version != 1 || pin.Action != profile || pin.ChainID != 84532 || !nonzero(pin.Deployment, digest) ||
			(pin.Origin != "http://127.0.0.1:14532" && (len(pin.Origin) > 261 || !secureOrigin.MatchString(pin.Origin))) ||
			(origin+deployment != "" && (origin != pin.Origin || deployment != pin.Deployment)) ||
			len(pin.Drafts)+len(pin.Markets)+len(pin.Events) != 0 || pin.ReviewURL+pin.Account+pin.AgentID+pin.Status+pin.Token+pin.PoolID != "" {
			return Result{}, ErrProtocol
		}
		// Freeze the verified pair for this request, even if the operator
		// replaces the saved profile while the child is starting.
		env = append(env[:2], "BUNKER_CREATIONS_ORIGIN="+pin.Origin, "BUNKER_CREATIONS_DEPLOYMENT="+pin.Deployment)
		result, err := c.call(ctx, q, env)
		if err == nil && !result.matchesLaunch(q, pin) {
			return Result{}, ErrProtocol
		}
		return result, err
	}
	result, err := c.call(ctx, q, env)
	if err == nil && !result.matches(q, port) {
		return Result{}, ErrProtocol
	}
	return result, err
}

func (c Client) call(ctx context.Context, q Request, env []string) (Result, error) {
	input, err := json.Marshal(struct {
		Version int `json:"version"`
		Request
	}{1, q})
	if err != nil || len(input) > 8192 {
		return Result{}, ErrInvalid
	}

	cmd := exec.CommandContext(ctx, c.Binary, "creations", "request")
	cmd.Dir = "/"
	cmd.Env = env
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return Result{}, ErrUnavailable
	}
	if err = cmd.Start(); err != nil {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		return Result{}, ErrUnavailable
	}
	const maxReply = (512 << 10) + 1
	data, readErr := io.ReadAll(io.LimitReader(out, maxReply+1))
	if readErr != nil || len(data) > maxReply {
		_ = cmd.Process.Kill()
	}
	err = cmd.Wait()
	if ctx.Err() != nil {
		return Result{}, ctx.Err()
	}
	if readErr != nil || len(data) > maxReply {
		return Result{}, ErrProtocol
	}
	if err != nil {
		return Result{}, ErrUnavailable
	}
	var result Result
	if json.Unmarshal(data, &result) != nil {
		return Result{}, ErrProtocol
	}
	// Version 1 prints one compact line. Comparing the complete representation
	// rejects duplicate fields, unknown fields and lossy text conversions.
	encoded, err := json.Marshal(result)
	if err != nil || !bytes.Equal(data, append(encoded, '\n')) {
		return Result{}, ErrProtocol
	}
	return result, nil
}
