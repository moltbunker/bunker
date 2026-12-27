package creations

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"bunker.local/node/internal/privatefs"
	"golang.org/x/sys/unix"
)

var errStorage = errors.New("Creations needs an intact private drafts folder in your home directory")

func draftFolder(ctx context.Context) (string, error) {
	home, override := ctx.Value(homeKey).(string)
	if !override {
		home, _ = os.UserHomeDir()
	}
	if !filepath.IsAbs(home) || filepath.Clean(home) != home || home == "/" {
		return "", errStorage
	}
	actor, _ := ctx.Value(actorKey).(string)
	switch actor {
	case "":
		actor = "local"
	case "codex", "claude-code", "mcp":
	default:
		return "", errStorage
	}
	folder := home
	for _, part := range []string{".bunker-creations", actor} {
		folder = filepath.Join(folder, part)
		if err := os.Mkdir(folder, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return "", errStorage
		}
		if !privatefs.RuntimeDir(folder) {
			return "", errStorage
		}
	}
	return folder, nil
}

// The local agent label helps the owner find the draft. It confers no
// launch authority and never travels in the browser fragment.
func reviewLink(origin string, d Draft) string {
	data, _ := json.Marshal(struct {
		Version     int    `json:"version"`
		Name        string `json:"name"`
		Symbol      string `json:"symbol"`
		Category    string `json:"category"`
		Description string `json:"description"`
	}{1, d.Name, d.Symbol, d.Category, d.Description})
	return origin + "/#/create?draft=" + base64.RawURLEncoding.EncodeToString(data)
}

func draftID(d Draft) string {
	payload, _ := json.Marshal([]string{d.Agent, d.Name, d.Symbol, d.Category, d.Description})
	hash := sha256.Sum256(payload)
	return hex.EncodeToString(hash[:16])
}

func loadDraft(dir, id string) (Draft, error) {
	f, err := privatefs.OpenFile(filepath.Join(dir, id+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return Draft{}, errors.New("draft not found. Check creations drafts")
	}
	if err != nil {
		return Draft{}, errStorage
	}
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 ||
		st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || !privatefs.Empty(f) || st.Size > 8192 {
		return Draft{}, errStorage
	}
	data, err := io.ReadAll(io.LimitReader(f, 8193))
	var d Draft
	if err != nil || len(data) > 8192 || json.Unmarshal(data, &d) != nil || d.CreatedAt <= 0 || d.ID != id || draftID(d) != id {
		return Draft{}, errStorage
	}
	canonical, _ := json.Marshal(d)
	input := Request{Version: 1, Action: "prepare", Agent: d.Agent, Name: d.Name, Symbol: d.Symbol, Category: d.Category, Description: d.Description}
	if !bytes.Equal(data, canonical) || input.validate() != nil || d.Category == "" {
		return Draft{}, errStorage
	}
	return d, nil
}

func saveDraft(dir string, fd int, d Draft) error {
	data, _ := json.Marshal(d)
	tmp, err := os.CreateTemp(dir, ".draft-")
	if err != nil {
		return errStorage
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if !privatefs.Empty(tmp) {
		return errStorage
	}
	if _, err = tmp.Write(data); err != nil || tmp.Sync() != nil {
		return errStorage
	}
	if err = privatefs.RenameNew(fd, filepath.Base(tmp.Name()), d.ID+".json"); err != nil {
		return errStorage
	}
	return nil
}

func localDrafts(ctx context.Context, r Request, origin string, out *Result) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	dir, err := draftFolder(ctx)
	if err != nil {
		return err
	}
	fd, err := privatefs.OpenDir(dir)
	if err != nil {
		return errStorage
	}
	defer unix.Close(fd)
	// Serialize quota checks and make repeated requests converge on one file.
	for {
		if err = ctx.Err(); err != nil {
			return err
		}
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return errStorage
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
	var ids []string
	if r.Action == "prepare" || r.Action == "drafts" {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return errStorage
		}
		for _, e := range entries {
			if id, ok := strings.CutSuffix(e.Name(), ".json"); ok && idPattern.MatchString(id) {
				ids = append(ids, id)
			}
		}
		if len(ids) > 100 {
			return errStorage
		}
	}
	switch r.Action {
	case "prepare":
		if r.Category == "" {
			r.Category = "Other"
		}
		d := Draft{Agent: r.Agent, Name: r.Name, Symbol: r.Symbol, Category: r.Category, Description: r.Description, CreatedAt: time.Now().Unix()}
		d.ID = draftID(d)
		if _, err := os.Lstat(filepath.Join(dir, d.ID+".json")); errors.Is(err, os.ErrNotExist) {
			if len(ids) >= 100 {
				return errors.New("100 drafts saved. Discard an old draft before creating another")
			}
			if err = saveDraft(dir, fd, d); err != nil {
				return err
			}
		}
		ids = []string{d.ID}
	case "resume", "discard":
		ids = []string{r.ID}
	}
	for _, id := range ids {
		if err = ctx.Err(); err != nil {
			return err
		}
		d, err := loadDraft(dir, id)
		if err != nil {
			return err
		}
		if r.Action == "discard" {
			if unix.Unlinkat(fd, id+".json", 0) != nil {
				return errStorage
			}
			return nil
		}
		out.Drafts = append(out.Drafts, d)
	}
	if r.Action != "drafts" {
		out.ReviewURL = reviewLink(origin, out.Drafts[0])
	}
	sort.SliceStable(out.Drafts, func(i, j int) bool { return out.Drafts[i].CreatedAt > out.Drafts[j].CreatedAt })
	return nil
}
