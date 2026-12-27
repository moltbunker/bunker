package creations

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/sha3"
)

const baseGenesis = "0x0dcc9e089e30b90ddfc55be9a37dd15bc551aeee999d2e2b51414c54eaf934e4"

// Only public deployment fields participate in the pinned V3 identity.
// An untrusted catalog cannot choose a controller or an issuer.
type deployment struct {
	ChainID          int               `json:"chainId"`
	Deployment       string            `json:"deployment"`
	Genesis          string            `json:"genesis"`
	ParentHeight     int64             `json:"parentHeight"`
	ParentHash       string            `json:"parentHash"`
	CheckpointHeight int64             `json:"checkpointHeight"`
	CheckpointHash   string            `json:"checkpointHash"`
	TermsHash        string            `json:"termsHash"`
	PlanDigest       string            `json:"planDigest"`
	Factory          string            `json:"factory"`
	Installer        string            `json:"installer"`
	Contracts        map[string]string `json:"contracts"`
	CodeHashes       map[string]string `json:"codeHashes"`
}

func decodeDocument(data []byte, dst any, strict bool) bool {
	if !utf8.Valid(data) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var check func(int) bool
	check = func(depth int) bool {
		if depth > 12 {
			return false
		}
		token, err := dec.Token()
		if err != nil {
			return false
		}
		if _, ok := token.(json.Delim); !ok {
			return true
		}
		seen := map[string]bool{}
		for dec.More() {
			if token == json.Delim('{') {
				key, err := dec.Token()
				name, ok := key.(string)
				if err != nil || !ok || seen[strings.ToLower(name)] {
					return false
				}
				seen[strings.ToLower(name)] = true
			}
			if !check(depth + 1) {
				return false
			}
		}
		_, err = dec.Token()
		return err == nil
	}
	if !check(0) {
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		return false
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	if strict {
		dec.DisallowUnknownFields()
	}
	return dec.Decode(dst) == nil
}

func hashHex(b []byte) string {
	h := sha3.NewLegacyKeccak256()
	_, _ = h.Write(b)
	return "0x" + hex.EncodeToString(h.Sum(nil))
}

// Field order and spelling are part of the launcher's public digest format.
func (d deployment) key() string {
	type contracts struct {
		RPC, Manager, Hook, Controller, Router, Bunker, Weth, Escrow, Creator, Treasury, Trader, BasePoolID string
		MultiUser                                                                                           bool   `json:"multiUser"`
		Registry                                                                                            string `json:"registry"`
		Verifier                                                                                            string `json:"verifier"`
		USDC                                                                                                string `json:"usdc"`
		USDCPoolID                                                                                          string `json:"usdcPoolId"`
	}
	type setup struct {
		PlanDigest       string            `json:"planDigest"`
		TermsHash        string            `json:"termsHash"`
		CheckpointHeight int64             `json:"checkpointHeight"`
		CheckpointHash   string            `json:"checkpointHash"`
		CodeHashes       map[string]string `json:"codeHashes"`
		Factory          string            `json:"factory"`
		Installer        string            `json:"installer"`
	}
	c := d.Contracts
	data, _ := json.Marshal(struct {
		Contracts    contracts
		Genesis      string
		ParentHeight int64
		ParentHash   string
		Holders      bool
		Sepolia      setup `json:"sepolia"`
	}{
		contracts{"", c["manager"], c["hook"], c["controller"], c["router"], c["bunker"], c["weth"], c["escrow"], "", c["treasury"], "", c["basePoolId"], true, c["registry"], c["verifier"], c["usdc"], c["usdcPoolId"]},
		d.Genesis, d.ParentHeight, d.ParentHash, false,
		setup{d.PlanDigest, d.TermsHash, d.CheckpointHeight, d.CheckpointHash, d.CodeHashes, d.Factory, d.Installer},
	})
	return hashHex(append([]byte("base-84532/logs/v3/"+d.TermsHash+"/"), data...))
}

func lowerHash(s string) bool    { return digest(s) && s == strings.ToLower(s) }
func lowerAddress(s string) bool { return address(s) && s == strings.ToLower(s) }

func (d deployment) valid(pin string) bool {
	if d.ChainID != sepoliaChain || d.Deployment != pin || !lowerHash(pin) || d.Genesis != baseGenesis || d.ParentHeight <= 0 || d.CheckpointHeight <= d.ParentHeight ||
		d.CheckpointHeight > 1<<53-1 || len(d.Contracts) != 13 || len(d.CodeHashes) != 11 {
		return false
	}
	seen := map[string]bool{}
	for _, v := range []string{d.Genesis, d.CheckpointHash, d.ParentHash, d.TermsHash, d.PlanDigest, d.Contracts["basePoolId"], d.Contracts["usdcPoolId"]} {
		if !lowerHash(v) || seen[v] {
			return false
		}
		seen[v] = true
	}
	for _, v := range []string{d.Factory, d.Installer, d.Contracts["treasury"], d.Contracts["verifier"]} {
		if !lowerAddress(v) || seen[v] {
			return false
		}
		seen[v] = true
	}
	for _, role := range []string{"manager", "hook", "controller", "bunker", "router", "registry", "weth", "usdc", "escrow", "factory", "installer"} {
		v := d.CodeHashes[role]
		if !lowerHash(v) || seen[v] {
			return false
		}
		seen[v] = true
		if role == "factory" || role == "installer" {
			continue
		}
		addr := d.Contracts[role]
		if !lowerAddress(addr) || seen[addr] {
			return false
		}
		seen[addr] = true
	}
	return d.key() == pin
}

// ABI encoding of (uint256 chainId, address controller, address issuer,
// string symbol). Never substitute the optional local agent label.
func agentID(controller, account, symbol string) string {
	var b [192]byte
	binary.BigEndian.PutUint64(b[24:32], sepoliaChain)
	copyAddress(b[32:64], controller)
	copyAddress(b[64:96], account)
	b[127] = 128
	b[159] = byte(len(symbol))
	copy(b[160:], symbol)
	return hashHex(b[:])
}

func copyAddress(word []byte, addr string) {
	data, _ := hex.DecodeString(addr[2:])
	copy(word[12:], data)
}

func (d deployment) poolID(token string) string {
	a, b := token, d.Contracts["bunker"]
	if a > b {
		a, b = b, a
	}
	var raw [160]byte
	copyAddress(raw[:32], a)
	copyAddress(raw[32:64], b)
	raw[127] = 60
	copyAddress(raw[128:], d.Contracts["hook"])
	return hashHex(raw[:])
}

type listing struct {
	AgentID    string `json:"agentId"`
	Creator    string `json:"creator"`
	Token      string `json:"token"`
	PoolID     string `json:"poolId"`
	Symbol     string `json:"symbol"`
	Name       string `json:"name"`
	LaunchedAt int64  `json:"launchedAt"`
}
type snapshot struct {
	Block     int64     `json:"block"`
	BlockTime int64     `json:"blockTime"`
	BlockHash string    `json:"blockHash"`
	Markets   []listing `json:"markets"`
}
type directory struct {
	snapshot
	ChainID    int       `json:"chainId"`
	Deployment string    `json:"deployment"`
	Confidence string    `json:"confidence"`
	Stale      *bool     `json:"stale"`
	Recent     *snapshot `json:"recent"`
	After      string    `json:"after"`
}

// Read only deployment-bound catalog data. A recent observation can be
// reorganized away. An absent entry never authorizes an automatic retry.
func (l launcher) status(ctx context.Context, d deployment, out *Result) error {
	path := "/api/v1/base/markets"
	out.Status = "not_found"
	seen := map[string]bool{}
	var head snapshot
	now := time.Now().Unix()
	collect := func(batch snapshot, state string) error {
		for _, m := range batch.Markets {
			if !lowerHash(m.AgentID) || !lowerHash(m.PoolID) || !lowerAddress(m.Token) || !lowerAddress(m.Creator) ||
				d.poolID(m.Token) != m.PoolID || m.LaunchedAt <= 0 || m.LaunchedAt > batch.BlockTime ||
				state == "recent" && m.LaunchedAt < head.BlockTime {
				return errCatalog
			}
			for _, contract := range d.Contracts {
				if m.Token == contract {
					return errCatalog
				}
			}
			for _, id := range []string{m.PoolID, m.Token, m.AgentID} {
				if seen[id] {
					return errCatalog
				}
				seen[id] = true
			}
			if m.AgentID != out.AgentID {
				continue
			}
			if m.Creator != out.Account || m.Symbol != "" && m.Symbol != out.Drafts[0].Symbol ||
				m.Name != "" && m.Name != out.Drafts[0].Name {
				return errCatalog
			}
			out.Status, out.PoolID, out.Token = state, m.PoolID, m.Token
		}
		return nil
	}
	for n := 0; n < 20; n++ {
		var page directory
		b, err := l.read(ctx, path)
		if err != nil || !decodeDocument(b, &page, false) || page.ChainID != sepoliaChain || page.Deployment != l.Deployment ||
			page.Stale == nil || *page.Stale || page.Confidence != "finalized-events" || page.Block < d.CheckpointHeight || !lowerHash(page.BlockHash) ||
			page.BlockTime <= 0 || page.BlockTime > now+30 || page.Markets == nil || len(page.Markets) > 100 {
			return errCatalog
		}
		if n == 0 {
			head = page.snapshot
			if x := page.Recent; x != nil {
				if x.Block <= head.Block || !lowerHash(x.BlockHash) || x.BlockHash == head.BlockHash || x.BlockTime < head.BlockTime || x.BlockTime < now-180 || x.BlockTime > now+30 || x.Markets == nil || len(x.Markets) > 20 {
					return errCatalog
				}
				if err := collect(*x, "recent"); err != nil {
					return err
				}
			}
		} else if page.Recent != nil || page.Block != head.Block || page.BlockHash != head.BlockHash || page.BlockTime != head.BlockTime {
			return errCatalog
		}
		if err := collect(page.snapshot, "finalized"); err != nil {
			return err
		}
		if page.After == "" {
			return nil
		}
		if !lowerHash(page.After) || len(page.Markets) == 0 || page.Markets[len(page.Markets)-1].PoolID != page.After {
			return errCatalog
		}
		path = "/api/v1/base/markets?at=" + head.BlockHash + "&after=" + page.After
	}
	return errCatalog
}
