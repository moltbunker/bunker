package creations

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"bunker.local/node/internal/privatefs"
	"golang.org/x/net/html"
	"golang.org/x/sys/unix"
)

const sepoliaChain = 84532
const rehearsalOrigin = "http://127.0.0.1:14532"

var (
	errProfile    = errors.New("configure the reviewed Base Sepolia origin and deployment with bunker creations launcher")
	errUnverified = errors.New("could not verify the direct V3 Launcher on Base Sepolia. Check its build, chain and deployment")
	secureOrigin  = regexp.MustCompile(`^https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
)

// Launcher settings belong to the operator. They cannot be supplied in a
// draft, MCP argument, renderer request or network response.
type launcher struct {
	Origin     string `json:"origin"`
	Deployment string `json:"deployment"`
}

func (l launcher) valid() bool {
	return (l.Origin == rehearsalOrigin || len(l.Origin) <= 261 && secureOrigin.MatchString(l.Origin)) &&
		digest(l.Deployment) && l.Deployment == strings.ToLower(l.Deployment)
}

func profilePath(ctx context.Context) (string, error) {
	dir, err := draftFolder(ctx)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(dir), "launcher.json"), nil
}

// SetLauncher is only called by the explicit local configuration command.
// Validate the destination before replacing the previous known settings.
func SetLauncher(ctx context.Context, origin, deployment string) error {
	l := launcher{origin, deployment}
	if !l.valid() || os.Getenv("BUNKER_CREATIONS_ORIGIN") != "" || os.Getenv("BUNKER_CREATIONS_DEPLOYMENT") != "" {
		return errProfile
	}
	if _, err := l.verify(ctx); err != nil {
		return err
	}
	path, err := profilePath(ctx)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".profile-*")
	if err != nil {
		return errStorage
	}
	defer os.Remove(tmp.Name())
	data, _ := json.Marshal(l)
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil || ctx.Err() != nil || os.Rename(tmp.Name(), path) != nil {
		return errStorage
	}
	return nil
}

func getLauncher(ctx context.Context) (launcher, error) {
	l := launcher{os.Getenv("BUNKER_CREATIONS_ORIGIN"), os.Getenv("BUNKER_CREATIONS_DEPLOYMENT")}
	if l.Origin == "" && l.Deployment == "" {
		path, err := profilePath(ctx)
		if err != nil {
			return l, err
		}
		f, err := privatefs.OpenFile(path)
		if err != nil {
			return l, errProfile
		}
		defer f.Close()
		var st unix.Stat_t
		if unix.Fstat(int(f.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || !privatefs.Empty(f) {
			return l, errProfile
		}
		b, err := io.ReadAll(io.LimitReader(f, 1025))
		if err != nil || len(b) > 1024 || json.Unmarshal(b, &l) != nil {
			return l, errProfile
		}
		raw, _ := json.Marshal(l)
		if !bytes.Equal(raw, b) {
			return l, errProfile
		}
	}
	if !l.valid() {
		return l, errProfile
	}
	return l, nil
}

func (l launcher) read(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.Origin+path, nil)
	if err != nil {
		return nil, errUnverified
	}
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("Origin", l.Origin)
	tr := &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 32768}
	defer tr.CloseIdleConnections()
	c := http.Client{Transport: tr, Timeout: 9 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		return nil, errUnverified
	}
	defer res.Body.Close()
	typ, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	want, max := "application/json", int64(1<<20)
	if path == "/" {
		want, max = "text/html", 256<<10
	}
	if err != nil || typ != want || res.StatusCode != 200 {
		return nil, errUnverified
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, errUnverified
	}
	return b, nil
}

func (l launcher) verify(ctx context.Context) (deployment, error) {
	var d deployment
	b, err := l.read(ctx, "/")
	if err != nil {
		return d, err
	}
	z := html.NewTokenizer(bytes.NewReader(b))
	found := false
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		t := z.Token()
		if t.Data == "body" {
			break
		}
		if t.Data != "meta" {
			continue
		}
		var name, content string
		for _, a := range t.Attr {
			switch a.Key {
			case "name":
				name = a.Val
			case "content":
				content = a.Val
			}
		}
		if name == "bunker-creations" {
			if found || content != "3:84532:"+l.Deployment {
				return d, errUnverified
			}
			found = true
		}
	}
	if !found {
		return d, errUnverified
	}
	data, err := l.read(ctx, "/api/v1/base/wallet")
	if err != nil || !decodeDocument(data, &d, true) || !d.valid(l.Deployment) {
		return d, errUnverified
	}
	return d, nil
}

func direct(ctx context.Context, r Request, out *Result) error {
	l, err := getLauncher(ctx)
	if err != nil {
		return err
	}
	out.ChainID, out.Deployment = sepoliaChain, l.Deployment
	if r.Action == "launcher" {
		out.Origin = l.Origin
		return nil
	}
	if err = localDrafts(ctx, Request{Version: 1, Action: "resume", ID: r.ID}, "", out); err != nil {
		return err
	}
	out.ReviewURL = ""
	d, err := l.verify(ctx)
	if err != nil {
		return err
	}
	draft := out.Drafts[0]
	out.Account = strings.ToLower(r.Account)
	out.AgentID = agentID(d.Contracts["controller"], out.Account, draft.Symbol)
	if r.Action == "launch_status" {
		return l.status(ctx, d, out)
	}
	// Only public issuer and token fields enter the browser fragment. The
	// wallet independently simulates, requests consent and submits once.
	payload, _ := json.Marshal(struct {
		Version    int    `json:"version"`
		ChainID    int    `json:"chainId"`
		Deployment string `json:"deployment"`
		Name       string `json:"name"`
		Symbol     string `json:"symbol"`
		Account    string `json:"account"`
	}{3, sepoliaChain, l.Deployment, draft.Name, draft.Symbol, out.Account})
	out.ReviewURL = l.Origin + "/#/create?draft=" + base64.RawURLEncoding.EncodeToString(payload)
	return nil
}
