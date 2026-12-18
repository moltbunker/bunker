//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/rpc"
)

// A link to a public GitHub repository names a project made with bunker new.
// Bunker reads two files of one exact commit over HTTPS: bunker.json and the
// source file it names. It never clones, unpacks or runs anything from the
// repository, and it follows no redirect.

type gitHubLink = rpc.GitHubLink

// gitHubSource is one fetched version.
type gitHubSource struct {
	link   gitHubLink
	commit string // 40 lowercase hex digits
	dir    string // the private local folder that holds the two files
}

// testGitHub is set only when a test build is linked. It names a stand-in on
// this computer for both GitHub hosts.
var testGitHub string

func (s gitHubSource) name() string { return s.link.Source(s.commit) }

func gitHubGet(ctx context.Context, url, accept string, limit int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "bunker")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	client := &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, 0, err
	}
	if int64(len(body)) > limit {
		return nil, res.StatusCode, errGitHubSize
	}
	return body, res.StatusCode, nil
}

var errGitHubSize = errors.New("too large")

// notNow marks a failure that says nothing about the version itself: no
// connection, a busy builder, a limit. The same version is worth another try.
type notNow struct{ error }

func (e notNow) Unwrap() error { return e.error }

// gitHubFailure turns an answer that is not the file into advice. what names
// the thing asked for, and missing is the whole sentence for "not there".
func gitHubFailure(ctx context.Context, status int, err error, what, missing string) error {
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, errGitHubSize):
		return errors.New(what + " is too large. An agent is one source file of at most 64 KiB")
	case err != nil:
		return notNow{errors.New("cannot reach GitHub. Check the internet connection and try again")}
	case status == http.StatusNotFound || status == http.StatusUnprocessableEntity:
		return errors.New(missing)
	case status == http.StatusMovedPermanently || status == http.StatusFound || status == http.StatusTemporaryRedirect:
		return notNow{errors.New("that repository has moved. Use its new link")}
	case status == http.StatusForbidden || status == http.StatusTooManyRequests:
		return notNow{errors.New("GitHub is limiting requests from this network. Try again in an hour")}
	case status == http.StatusConflict:
		return errors.New("that repository is empty")
	}
	return notNow{fmt.Errorf("GitHub answered with an error (%d). Try again later", status)}
}

func gitHubHosts() (api, raw string) {
	if testGitHub != "" {
		return testGitHub + "/api", testGitHub + "/raw"
	}
	return "https://api.github.com", "https://raw.githubusercontent.com"
}

// resolveGitHub asks which commit a link means today. A link that names a
// full commit is answered without a request.
func resolveGitHub(ctx context.Context, l gitHubLink) (string, error) {
	if rpc.GitHubCommit(l.Ref) {
		return l.Ref, nil
	}
	ref := l.Ref
	if ref == "" {
		ref = "HEAD"
	}
	api, _ := gitHubHosts()
	// This media type answers with the commit alone, as text.
	body, status, err := gitHubGet(ctx, api+"/repos/"+l.Owner+"/"+l.Repo+"/commits/"+ref, "application/vnd.github.sha", 64)
	if err != nil || status != http.StatusOK {
		return "", gitHubFailure(ctx, status, err, "GitHub's answer",
			"GitHub has no public repository or version at that link. A private repository can't be deployed from a link")
	}
	commit := strings.TrimSpace(string(body))
	if !rpc.GitHubCommit(commit) {
		return "", errors.New("GitHub did not name one exact version for that link")
	}
	return commit, nil
}

// fetchGitHub resolves a link to one commit and saves bunker.json and the
// source file it names under root. accept reads bunker.json and returns the
// name of the source file, or refuses the project before anything else is
// fetched or built.
func fetchGitHub(ctx context.Context, l gitHubLink, root string, accept func(project []byte) (string, error)) (gitHubSource, error) {
	s := gitHubSource{link: l}
	var err error
	if s.commit, err = resolveGitHub(ctx, l); err != nil {
		return s, err
	}
	_, raw := gitHubHosts()
	base := raw + "/" + l.Owner + "/" + l.Repo + "/" + s.commit + "/"
	where := projectFile
	if l.Folder != "" {
		base += l.Folder + "/"
		where += " in " + l.Folder
	}
	project, status, err := gitHubGet(ctx, base+projectFile, "", 64<<10)
	if err != nil || status != http.StatusOK {
		return s, gitHubFailure(ctx, status, err, where, "that repository has no "+where+" at this version, so Bunker can't build it. "+
			"It deploys projects made with: bunker new NAME")
	}
	name, err := accept(project)
	if err != nil {
		return s, err
	}
	if !rpc.GitHubFile(name) || strings.EqualFold(name, projectFile) {
		return s, errors.New(projectFile + " names a source file Bunker can't fetch")
	}
	source, status, err := gitHubGet(ctx, base+name, "", 64<<10)
	if err != nil || status != http.StatusOK {
		return s, gitHubFailure(ctx, status, err, name, "that repository has no "+name+" beside "+projectFile+" at this version")
	}
	if len(source) == 0 {
		return s, errors.New(name + " is empty in that repository")
	}
	// One folder for each exact version. Nothing in it is ever run.
	s.dir = root
	for _, part := range append([]string{"", "github.com", l.Owner, l.Repo, s.commit}, strings.Split(l.Folder, "/")...) {
		s.dir = filepath.Join(s.dir, part)
		if err := os.Mkdir(s.dir, 0700); err != nil && !errors.Is(err, os.ErrExist) || !privatefs.RuntimeDir(s.dir) {
			return s, notNow{errors.New("cannot use the private source folder")}
		}
	}
	for file, data := range map[string][]byte{projectFile: project, name: source} {
		if err := replaceFile(filepath.Join(s.dir, file), data); err != nil {
			return s, notNow{errors.New("cannot save the fetched source")}
		}
	}
	return s, nil
}

// replaceFile writes a private file in one step, so that a stopped fetch
// leaves either the old bytes or the new ones.
func replaceFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".fetch-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Chmod(0600)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closed := tmp.Close(); err == nil {
		err = closed
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
