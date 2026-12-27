package creations

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Only the public catalog and wallet history are read. Nothing returned by
// this service selects a destination, wallet operation or executable.
type catalogClient struct {
	origin string
	http   *http.Client
}

var errOffline = errors.New("local Launcher unavailable. Start the local service and refresh")

func (c catalogClient) read(ctx context.Context, path string, body any, dest any) error {
	method := http.MethodGet
	var in io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return errCatalog
		}
		in = bytes.NewReader(data)
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, c.origin+"/api/v1/"+path, in)
	if err != nil {
		return errOffline
	}
	req.Header.Set("Origin", c.origin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if body == nil {
		req.Header.Set("X-Launcher-View", "catalog")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errOffline
	}
	defer resp.Body.Close()
	typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != 200 || typ != "application/json" {
		return errCatalog
	}
	const maxPage = 4 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxPage+1))
	if err != nil || len(b) > maxPage || json.Unmarshal(b, dest) != nil {
		return errCatalog
	}
	return nil
}

type eventRow struct {
	Hash                                   string
	Block, Time, Index                     int64
	Kind, Side, Account, Trader, Recipient string
}
type publicMarket struct {
	eventRow
	PoolID, AgentID, Name, Symbol, Creator, Token string
	CreatorEarned, CreatorClaimed, CreatorFees    string
}
type catalogPage struct {
	ChainID, Block, Revision, ObservedAt int64
	BlockHash, Source, PageVersion       string
	Contracts                            struct{ Controller, Service string }
	Markets                              []publicMarket
	NextOffset                           *int
}

var decimal = regexp.MustCompile(`^[0-9]{1,32}(\.[0-9]{1,18})?$`)

func amount(s string) *big.Rat {
	if !decimal.MatchString(s) {
		return nil
	}
	n, _ := new(big.Rat).SetString(s)
	return n
}
func (m publicMarket) checked() (Market, error) {
	earned, paid, due := amount(m.CreatorEarned), amount(m.CreatorClaimed), amount(m.CreatorFees)
	if earned == nil || paid == nil || due == nil || new(big.Rat).Add(paid, due).Cmp(earned) != 0 ||
		!digest(m.PoolID) || !digest(m.AgentID) || !address(m.Creator) || !address(m.Token) ||
		!ticker.MatchString(m.Symbol) || !plain(m.Name, 48) || strings.TrimSpace(m.Name) == "" {
		return Market{}, errCatalog
	}
	return Market{PoolID: m.PoolID, AgentID: m.AgentID, Name: m.Name, Symbol: m.Symbol, Creator: m.Creator, Token: m.Token,
		Earned: m.CreatorEarned, Claimed: m.CreatorClaimed, Claimable: m.CreatorFees}, nil
}

func readCatalog(ctx context.Context, r Request, origin string, result *Result) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	transport := &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 32768}
	defer transport.CloseIdleConnections()
	c := catalogClient{origin, &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	var head catalogPage
	launches := map[string]eventRow{}
	seen := map[string]bool{}
	path := "state"
	for offset := 0; ; offset += 100 {
		var page catalogPage
		if err := c.read(ctx, path, nil, &page); err != nil {
			return err
		}
		now := time.Now().Unix()
		if page.ChainID != 31337 || page.Source != "postgresql" || !digest(page.BlockHash) || page.Block < 0 || page.Revision < 1 ||
			!address(page.Contracts.Controller) || !address(page.Contracts.Service) ||
			page.ObservedAt < now-30 || page.ObservedAt > now+5 || page.Markets == nil || len(page.Markets) > 100 {
			return errCatalog
		}
		if offset == 0 {
			head = page
		} else if page.Block != head.Block || page.BlockHash != head.BlockHash ||
			page.Revision != head.Revision || page.PageVersion != head.PageVersion || page.Contracts != head.Contracts || len(page.Markets) == 0 {
			return errCatalog
		}
		for _, item := range page.Markets {
			m, err := item.checked()
			if err != nil {
				return err
			}
			for _, id := range []string{"pool:" + m.PoolID, "agent:" + m.AgentID, "symbol:" + m.Symbol} {
				key := strings.ToLower(id)
				if seen[key] {
					return errCatalog
				}
				seen[key] = true
			}
			if !strings.EqualFold(m.Creator, r.Account) {
				continue
			}
			launches[strings.ToLower(m.PoolID)] = item.eventRow
			switch r.Action {
			case "activity":
			case "claim":
				if strings.EqualFold(m.PoolID, r.PoolID) {
					result.Markets = append(result.Markets, m)
				}
			default:
				if len(result.Markets) >= 1000 {
					return errors.New("too many markets for one Creations response")
				}
				result.Markets = append(result.Markets, m)
			}
		}
		if page.NextOffset == nil {
			break
		}
		if *page.NextOffset != offset+100 || len(page.Markets) != 100 || offset >= 9900 || head.PageVersion == "" || len(head.PageVersion) > 512 {
			return errCatalog
		}
		path = fmt.Sprintf("state?offset=%d&version=%s", offset+100, url.QueryEscape(head.PageVersion))
	}
	switch r.Action {
	case "claim":
		if len(result.Markets) != 1 || amount(result.Markets[0].Claimable).Sign() <= 0 {
			return errors.New("no claimable creator fees for this wallet and pool")
		}
		result.ReviewURL = origin + "/#/admin/" + result.Markets[0].PoolID + "/fees"
	case "activity":
		if err := c.history(ctx, r.Account, head, launches, result); err != nil {
			return err
		}
	}
	if time.Now().Unix()-head.ObservedAt > 30 {
		return errCatalog
	}
	return nil
}

func (c catalogClient) history(ctx context.Context, account string, head catalogPage, launches map[string]eventRow, result *Result) error {
	var page struct {
		Account, BlockHash, PoolID, Kind string
		Revision                         int64
		Count, Offset, NextOffset        int
		Trades, Claims, Activity         []eventRow
		Launches                         []string
	}
	query := map[string]any{"blockHash": head.BlockHash, "revision": head.Revision, "account": account}
	if err := c.read(ctx, "external/history", query, &page); err != nil {
		return err
	}
	if page.Account != account || page.Revision != head.Revision || page.BlockHash != head.BlockHash ||
		page.Offset != 0 || page.Count < 0 || page.PoolID != "" || page.Kind != "" || page.Trades == nil || page.Activity == nil || page.Launches == nil || page.Claims == nil ||
		page.NextOffset != 0 && page.Count <= 100 || page.Count > 100 && page.NextOffset != 100 {
		return errCatalog
	}
	rows := make([]eventRow, 0, 100)
	for _, pool := range page.Launches {
		row, ok := launches[strings.ToLower(pool)]
		if !ok {
			return errCatalog
		}
		row.Kind = "launch"
		rows = append(rows, row)
	}
	for _, row := range page.Trades {
		if !strings.EqualFold(row.Trader, account) || (row.Side != "buy" && row.Side != "sell") {
			return errCatalog
		}
		row.Kind = row.Side
		rows = append(rows, row)
	}
	for _, row := range page.Claims {
		if !strings.EqualFold(row.Recipient, account) {
			return errCatalog
		}
		row.Kind = "claim"
		rows = append(rows, row)
	}
	for _, row := range page.Activity {
		if !strings.EqualFold(row.Account, account) || (row.Kind != "swap" && row.Kind != "hosting") {
			return errCatalog
		}
		rows = append(rows, row)
	}
	if len(rows) != min(page.Count, 100) {
		return errCatalog
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Block == rows[j].Block {
			return rows[i].Index > rows[j].Index
		}
		return rows[i].Block > rows[j].Block
	})
	for i, row := range rows {
		if !digest(row.Hash) || row.Index < 0 || row.Block < 1 || row.Block > head.Block || row.Time < 1 ||
			i > 0 && rows[i-1].Block == row.Block && rows[i-1].Index == row.Index {
			return errCatalog
		}
		result.Events = append(result.Events, Event{Kind: row.Kind, Hash: row.Hash, Block: row.Block, Time: row.Time})
	}
	return nil
}
