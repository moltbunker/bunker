//go:build integration && linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"mime"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/discovery"
	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/records"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/site"
	"bunker.local/node/internal/wasmapp"
)

// The only input to site pack is this synthetic folder in the container.
func websiteFiles(t *testing.T) map[string][]byte {
	t.Helper()
	im := image.NewNRGBA(image.Rect(0, 0, 768, 512))
	if _, err := rand.Read(im.Pix); err != nil {
		t.Fatal(err)
	}
	var photo bytes.Buffer
	if err := png.Encode(&photo, im); err != nil || photo.Len() <= 1<<20 {
		t.Fatal("expected a PNG larger than 1 MiB", err)
	}
	files := map[string][]byte{
		"index.html":       []byte(`<!doctype html><title>Atlas</title><link rel="stylesheet" href="/assets/site.css"><a href="guide/">Guide</a><script src="/assets/app.js"></script>`),
		"guide/index.html": []byte(`<!doctype html><title>Guide</title><a href="../">Atlas</a><img src="../assets/map.png" alt="Map">`),
		"assets/site.css":  []byte("body { color: #de2534; }"),
		"assets/app.js":    []byte("document.documentElement.lang = 'en';"),
		"assets/map.png":   photo.Bytes(),
	}
	for path, data := range files {
		name := filepath.Join("/lab/public", path)
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func websiteDenied(t *testing.T, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/lab/bunker", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var exit *exec.ExitError
	// Deploy can print human-readable progress before the final JSON error.
	diagnostic := bytes.TrimSpace(stderr.Bytes())
	last := diagnostic[bytes.LastIndexByte(diagnostic, '\n')+1:]
	var reason struct{ Error string }
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || ctx.Err() != nil || len(out) != 0 ||
		json.Unmarshal(last, &reason) != nil || reason.Error == "" {
		t.Fatalf("expected a CLI refusal for %s, got %v", args[3], err)
	}
	return last
}

// The server must announce its own ephemeral loopback address. Only this
// literal local origin is allowed, and the client never follows redirects.
func websiteHTTP(t *testing.T, manifest string, args ...string) (string, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	cmd := exec.CommandContext(ctx, "/lab/bunker", args...)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 4 * time.Second
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	closeServer := sync.OnceFunc(func() {
		cancel()
		_ = cmd.Wait()
	})
	t.Cleanup(closeServer)
	var report struct{ URL, Manifest string }
	decode := make(chan error, 1)
	go func() { decode <- json.NewDecoder(io.LimitReader(out, 4096)).Decode(&report) }()
	select {
	case err = <-decode:
		if err != nil || report.Manifest != manifest || !regexp.MustCompile(`^http://127[.]0[.]0[.]1:[1-9][0-9]{3,4}/$`).MatchString(report.URL) {
			t.Fatalf("invalid site %s response: %v", args[4], err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no local site URL")
	}
	return report.URL, closeServer
}

func websiteRead(t *testing.T, base string, files map[string][]byte) {
	t.Helper()
	client := &http.Client{
		Timeout: 45 * time.Second, Transport: &http.Transport{DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	request := func(method, path, key, value string, status int, contentType string, want []byte) http.Header {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if key != "" {
			req.Header.Set(key, value)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != status {
			t.Fatalf("%s /%s: expected %d, received %d", method, path, status, resp.StatusCode)
		}
		if contentType != "" {
			got, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
			if err != nil || got != contentType && !(contentType == "text/javascript" && got == "application/javascript") {
				t.Fatalf("wrong content type for %s: %q", path, got)
			}
		}
		if want != nil {
			data, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(want))+1))
			if err != nil || !bytes.Equal(data, want) {
				t.Fatalf("response differs from the original %s", path)
			}
		}
		return resp.Header
	}
	headers := request("GET", "", "", "", 200, "text/html", files["index.html"])
	if etag := headers.Get("ETag"); etag == "" {
		t.Fatal("no ETag")
	} else {
		request("GET", "", "If-None-Match", etag, 304, "", []byte{})
	}
	request("GET", "guide/", "", "", 200, "text/html", files["guide/index.html"])
	request("GET", "assets/site.css?v=1", "", "", 200, "text/css", files["assets/site.css"])
	request("GET", "assets/app.js", "", "", 200, "text/javascript", files["assets/app.js"])
	const asset = "assets/map.png"
	photo := files[asset]
	length := strconv.Itoa(len(photo))
	if request("HEAD", asset, "", "", 200, "image/png", []byte{}).Get("Content-Length") != length {
		t.Fatal("wrong image length")
	}
	request("GET", asset, "", "", 200, "image/png", photo)
	if request("GET", asset, "Range", "bytes=130999-263577", 206, "image/png", photo[130999:263578]).Get("Content-Range") != "bytes 130999-263577/"+length {
		t.Fatal("wrong byte range")
	}
	request("GET", asset, "Range", "bytes="+length+"-", 416, "", nil)
	request("GET", "missing.html", "", "", 404, "", nil)
}

// Require the public manifest from each distinct, authenticated provider
// for this release. The daemon rotates its preferred slot on every query.
func websiteProviders(t *testing.T, c agentControl, a *pb.Agent, r wasmapp.Release, replaced bool) {
	t.Helper()
	expected := r.Providers
	if replaced {
		spare, ok := r.SpareFor(1)
		if !ok {
			t.Fatal("missing spare")
		}
		expected[0] = spare.Key
	}
	seen := map[[32]byte]bool{}
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	for i := 0; i < 18 && len(seen) < 3; i++ {
		answer, err := c.query(ctx, a.Id, a.Release, "site", []byte("manifest"))
		if err != nil || answer.GetSlot() < 1 || answer.Slot > 3 || !bytes.Equal(answer.Agent, a.Id) || !bytes.Equal(answer.Release, a.Release) ||
			!bytes.Equal(answer.Activation, a.Activation) || !bytes.Equal(answer.Provider, expected[answer.Slot-1][:]) || sha256.Sum256(answer.Reply) != r.Expected {
			t.Fatal("invalid provider, activation or website manifest", err)
		}
		seen[[32]byte(answer.Provider)] = true
	}
	if len(seen) != 3 {
		t.Fatal("expected three distinct providers serving the same manifest")
	}
}

func activateWebsite(t *testing.T, owner, component string, deploy []string) agentView {
	t.Helper()
	approve := func(expect func(string) string, enter func(string)) {
		for _, step := range []string{"sign this public release", "sign activation"} {
			page := expect("Owner passphrase: ")
			if !strings.Contains(page, step) || !strings.Contains(page, owner) || !strings.Contains(page, component) || !strings.Contains(page, "Public routes site") {
				t.Fatal("missing website approval details")
			}
			enter(linuxTestPhrase)
		}
	}
	var a agentView
	if json.Unmarshal(linuxTestCLI(t, approve, deploy...), &a) != nil || a.State != "serving" || a.ClonesAlive != 3 || a.Activation == "" {
		t.Fatal("expected three live clones after activation")
	}
	return a
}

func TestDockerWebsite(t *testing.T) {
	mode := os.Getenv("BUNKER_TEST_FLEET")
	if mode != "delegated" && mode != "restricted" {
		t.Skip("requires the isolated website fleet driver")
	}
	if os.Getenv("HOME") != "/lab" || os.Getenv("TMPDIR") != "/lab" || os.Geteuid() != 1000 ||
		os.Getenv("BUNKER_TEST_EVM") != "0" || !privatefs.RuntimeDir("/lab") {
		t.Fatal("expected the isolated website container")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 11*time.Minute)
	defer cancel()
	put := func(name, value string) {
		t.Helper()
		if err := os.WriteFile("/lab/output", []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename("/lab/output", "/lab/"+name); err != nil {
			t.Fatal(err)
		}
	}
	get := func(name string) []byte {
		t.Helper()
		for end := time.Now().Add(90 * time.Second); ctx.Err() == nil && time.Now().Before(end); time.Sleep(150 * time.Millisecond) {
			if b, err := os.ReadFile("/lab/" + name); err == nil {
				return b
			}
		}
		t.Fatal("missing", name)
		return nil
	}
	start, stop, contact := daemonControls(t, ctx, "/lab/bunkerd")
	owner := &testDaemon{name: "owner", dir: "/lab/owner", args: []string{"--agents", "--show-contact"}}
	defer stop(owner, syscall.SIGTERM)
	start(owner)
	put("contact", contact(owner))
	stop(owner, syscall.SIGTERM)
	issuer, signing, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	list := discovery.Meeting{Network: "wasm", Generation: 1, Issuer: [32]byte(issuer)}
	for _, line := range strings.Split(strings.TrimSpace(string(get("points"))), "\n") {
		fields := strings.Fields(line)
		var key [32]byte
		if len(fields) != 2 || !decodePin(fields[0], &key) {
			t.Fatal("invalid provider contact")
		}
		list.Points = append(list.Points, discovery.Point{Public: key, Addrs: fields[1:]})
	}
	body, err := list.NodesPayload()
	if err != nil || len(list.Points) != 4 {
		t.Fatal("expected four invited providers", err)
	}
	signed, err := records.Seal(signing, body)
	if err != nil {
		t.Fatal(err)
	}
	put("nodes.cbor", string(signed))
	flags := []string{"--node", owner.dir, "--json"}
	command := func(args ...string) []string { return append(flags, args...) }
	files := websiteFiles(t)
	var packed struct {
		Pages, Files, Bytes          int
		Component, Receipt, Manifest string
	}
	pack := command("site", "pack", "/lab/public", "--out", "/lab/package")
	total := 0
	for _, b := range files {
		total += len(b)
	}
	if json.Unmarshal(linuxTestCLI(t, nil, pack...), &packed) != nil || packed.Pages != 2 || packed.Files != len(files) || packed.Bytes != total ||
		packed.Component != buildHex(sha256.Sum256(get("package/agent.wasm"))) || packed.Receipt != buildHex(sha256.Sum256(get("package/receipt.json"))) {
		t.Fatal("wrong package inventory")
	}
	websiteDenied(t, pack...)
	// The driver uses /lab/offline to acknowledge the primary outage.
	if err := os.Rename("/lab/public", "/lab/source-hidden"); err != nil {
		t.Fatal(err)
	}
	preview := command("site", "preview", "/lab/package", "--sha256", packed.Component)
	url, closePreview := websiteHTTP(t, packed.Manifest, preview...)
	websiteRead(t, url, files)
	closePreview()
	t.Log("offline pack and preview passed for nested HTML, CSS, JS, a large PNG, byte ranges, HEAD, ETag and 404")

	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ownerKey := hex.EncodeToString(pub)
	if mode == "delegated" {
		ownerKey, _ = linuxTestOwner(t)
	}
	owner.args = []string{"--agents", "--network", "wasm", "--reach", "network", "--nodes", "/lab/nodes.cbor", "--nodes-issuer", hex.EncodeToString(issuer)}
	start(owner)
	c := agentControl{owner.dir}
	options := []string{"--nodes", "--name", "atlas", "--minutes", "30", "--sha256", packed.Component, "--receipt-sha256", packed.Receipt, "--owner", ownerKey, "--vault", linuxTestVault}
	plan := append(command("site", "deploy", "/lab/package", "--plan"), options...)
	var review struct {
		Component       string `json:"component_sha256"`
		Receipt         string `json:"receipt_sha256"`
		Route           string
		Clones, Minutes int
		Nodes, Deployed bool
	}
	if json.Unmarshal(linuxTestCLI(t, nil, plan...), &review) != nil || review.Component != packed.Component || review.Receipt != packed.Receipt ||
		review.Route != "site" || review.Clones != 3 || !review.Nodes || review.Minutes != 30 || review.Deployed {
		t.Fatal("website deployment preview differs from the reviewed package")
	}
	deploy := append(command("deploy", "/lab/package", "--input", "manifest"), options...)
	draft := append(deploy, "--prepare-only")
	if !bytes.Contains(websiteDenied(t, draft...), []byte("fewer than four")) {
		t.Fatal("wrong three-host refusal")
	}
	put("join", "ok")
	get("joined")
	// Change an image byte while preserving the original manifest and build
	// receipt. With all providers now available, placement cannot hide an
	// accidental acceptance of these bytes.
	program := get("package/agent.wasm")
	offset := bytes.Index(program, files["assets/map.png"])
	if offset < 0 {
		t.Fatal("image missing from sealed package")
	}
	program[offset+(1<<20)] ^= 1
	if err := os.Rename("/lab/package/agent.wasm", "/lab/original"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/lab/package/agent.wasm", program, 0600); err != nil {
		t.Fatal(err)
	}
	websiteDenied(t, preview...)
	websiteDenied(t, draft...)
	if err := os.Rename("/lab/original", "/lab/package/agent.wasm"); err != nil {
		t.Fatal(err)
	}
	if agents, err := c.list(ctx); err != nil || len(agents) != 0 {
		t.Fatal("denied deployment left a draft", err)
	}
	t.Log("changed PNG refused by preview and deploy, missing fourth provider refused before signing")
	var a agentView
	if mode == "restricted" {
		if json.Unmarshal(linuxTestCLI(t, nil, draft...), &a) != nil || a.State != "prepared" {
			t.Fatal("expected unsigned release")
		}
	} else {
		a = activateWebsite(t, ownerKey, packed.Component, deploy)
	}
	var id, key [32]byte
	if !decodePin(a.ID, &id) || !decodePin(ownerKey, &key) || a.Owner != ownerKey || a.Component != packed.Component || a.SiteURL != site.URL(key, id) {
		t.Fatal("wrong website identity")
	}
	checkAddress := func() {
		t.Helper()
		var address struct{ URL, Release string }
		if json.Unmarshal(linuxTestCLI(t, nil, command("site", "address", a.Name)...), &address) != nil ||
			address.URL != a.SiteURL || address.Release != a.Release {
			t.Fatal("assigned address or release changed")
		}
		var list []agentView
		if json.Unmarshal(linuxTestCLI(t, nil, command("ls")...), &list) != nil || len(list) != 1 || list[0].ID != a.ID || list[0].SiteURL != a.SiteURL {
			t.Fatal("site address changed or missing from listing")
		}
	}
	checkAddress()
	live, err := c.get(ctx, id)
	if err != nil || len(live.GetRelease()) != 32 || hex.EncodeToString(live.Release) != a.Release || hex.EncodeToString(live.Activation) != a.Activation {
		t.Fatal("wrong release", err)
	}
	terms, err := c.deploymentTerms(ctx, &pb.DeploymentTermsRequest{Scope: "existing", Agent: id[:], Release: live.Release, IncludePayload: true})
	if err != nil {
		t.Fatal(err)
	}
	r, err := originalRelease(live, terms, time.Now())
	if err != nil || len(r.Routes) != 1 || r.Routes[0] != "site" || string(r.Probe) != "manifest" || buildHex(r.Expected) != packed.Manifest || buildHex(r.Receipt) != packed.Receipt {
		t.Fatal("release does not match the reviewed manifest", err)
	}
	serve := command("site", "serve", a.ID, "--release", a.Release)
	if mode == "restricted" {
		signature, err := records.Seal(private, terms.ReleasePayload)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.enroll(ctx, id[:], live.Release, signature); err != nil {
			t.Fatal(err)
		}
		if _, err := c.prove(ctx, id[:], live.Release); err == nil {
			t.Fatal("restricted hosts produced readiness proofs")
		}
		websiteDenied(t, serve...)
		t.Log("four restricted hosts refused activation and serving")
		return
	}
	if err := os.Rename("/lab/package", "/lab/unavailable"); err != nil {
		t.Fatal(err)
	}
	websiteDenied(t, command("site", "serve", a.ID, "--release", packed.Component)...)
	websiteProviders(t, c, live, r, false)
	url, closeServing := websiteHTTP(t, packed.Manifest, serve...)
	websiteRead(t, url, files)
	t.Log("three providers served the approved manifest, HTTP matched every byte without the original build folder")
	// Each service gets 512 clone ports above its contact address.
	hostIndex := func(endpoint string) int {
		t.Helper()
		for i, point := range list.Points {
			prefix, _, _ := strings.Cut(point.Addrs[0], "/tcp/")
			var port int
			if _, err := fmt.Sscanf(endpoint, prefix+"/tcp/%d", &port); err == nil && port > 42000+1000*i && port <= 42512+1000*i {
				return i
			}
		}
		t.Fatal("unrecognized placement")
		return -1
	}
	primary := hostIndex(r.Endpoints[0])
	used := map[int]bool{}
	for _, endpoint := range r.Endpoints {
		used[hostIndex(endpoint)] = true
	}
	if spare, ok := r.SpareFor(1); !ok || len(used) != 3 || used[hostIndex(spare.Endpoint)] {
		t.Fatal("expected three distinct services and a spare on the fourth")
	}
	waitReplacement := func(want bool) {
		t.Helper()
		for end := time.Now().Add(3 * time.Minute); time.Now().Before(end) && ctx.Err() == nil; time.Sleep(time.Second) {
			view, err := c.get(ctx, id)
			if err == nil && view.State == pb.Agent_STATE_SERVING && aliveClones(view) == 3 && view.Clones[0].Replacement == want {
				return
			}
		}
		t.Fatalf("provider transition timed out (replacement %t)", want)
	}
	put("down", strconv.Itoa(primary))
	get("offline")
	waitReplacement(true)
	websiteProviders(t, c, live, r, true)
	websiteRead(t, url, files)
	checkAddress()
	t.Log("cold spare and surviving providers served the same signed site during primary outage")
	put("up", strconv.Itoa(primary))
	get("online")
	waitReplacement(false)
	websiteProviders(t, c, live, r, false)
	closeServing()
	stop(owner, syscall.SIGTERM)
	start(owner)
	waitReplacement(false)
	url, closeServing = websiteHTTP(t, packed.Manifest, serve...)
	websiteRead(t, url, files)
	checkAddress()
	linuxTestCLI(t, nil, command("retire", a.ID, "--yes")...)
	for _, method := range []string{"GET", "HEAD"} {
		req, err := http.NewRequestWithContext(ctx, method, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("If-None-Match", "*")
		res, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusServiceUnavailable {
			t.Fatal("retired website still returned live metadata", method, res.StatusCode)
		}
	}
	closeServing()
	websiteDenied(t, serve...)
	t.Log("primary recovered, owner restarted, website remained intact and retirement closed access")
}
