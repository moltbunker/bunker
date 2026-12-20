//go:build (darwin && cgo) || linux

package agentstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/storageauth"
	"golang.org/x/sys/unix"
)

type Operation struct {
	Component                         [32]byte
	Action, Name, File, Node, Binding string
	Seconds                           int64
	Revision                          uint64
	IsFile                            bool
}
type Result struct {
	Revision uint64       `json:"revision,omitempty"`
	Writer   string       `json:"writer,omitempty"`
	Device   string       `json:"device,omitempty"`
	Expires  int64        `json:"expires,omitempty"`
	Warning  string       `json:"warning,omitempty"`
	Bytes    int64        `json:"bytes,omitempty"`
	Items    []Item       `json:"items,omitempty"`
	Agents   []string     `json:"agents,omitempty"`
	Secrets  []SecretInfo `json:"secrets,omitempty"`
}
type Item struct {
	Name string `json:"name"`
	Size int64  `json:"bytes"`
	File bool   `json:"artifact"`
}
type remote interface {
	call(context.Context, request) (response, error)
}
type Device struct {
	// Run is a pinned local sandbox. It receives one snapshot or one tool
	// name, never the owner's credentials or a connector's secret.
	Run           func(context.Context, []byte, [32]byte, []byte, string) ([]byte, error)
	owner, writer digest
	profile       string
	quota         int64
	now           func() time.Time
	connectors    []connector
	tls           *tls.Config
	gate          chan struct{}
	remote        remote
}

func (d *Device) Close() {
	if cl, ok := d.remote.(*client); ok {
		cl.http.CloseIdleConnections()
	}
}
func (d *Device) Owner() digest { return d.owner }

func summary(c catalog, names []string, device digest, now time.Time) Result {
	r := Result{Revision: c.Revision, Device: Encode(device), Writer: Encode(c.Writer), Expires: c.Expires, Bytes: c.total()}
	left := time.Unix(c.Expires, 0).Sub(now)
	switch {
	case left <= 0:
		r.Warning = "expired, retained for 30 days from expiry"
	case left <= 24*time.Hour:
		r.Warning = "expires within one day"
	case left <= 7*24*time.Hour:
		r.Warning = "expires within seven days"
	}
	for i, b := range c.Objects {
		r.Items = append(r.Items, Item{names[i], b.Size, b.File})
	}
	return r
}

func (d *Device) discover(ctx context.Context) (Result, error) {
	reply, err := d.remote.call(ctx, request{Op: "discover"})
	if err != nil {
		return Result{}, err
	}
	if len(reply.IDs) > MaxItems {
		return Result{}, ErrInvalid
	}
	seen := map[digest]bool{}
	for _, name := range reply.IDs {
		agent, e := Decode(name)
		if e != nil || seen[agent] {
			return Result{}, ErrInvalid
		}
		seen[agent] = true
		h, e := d.remote.call(ctx, request{Op: "head", Agent: agent})
		if e != nil {
			return Result{}, e
		}
		c, e := h.Head.verify(d.owner, agent)
		if e != nil {
			return Result{}, e
		}
		if e = d.remember(ctx, agent, c, h.Head.hash()); e != nil {
			return Result{}, e
		}
	}
	return Result{Agents: reply.IDs, Device: Encode(d.writer)}, nil
}

func (d *Device) Do(ctx context.Context, a *storageauth.Access, op Operation) (Result, error) {
	var zero Result
	select {
	case d.gate <- struct{}{}:
		defer func() { <-d.gate }()
	case <-ctx.Done():
		return zero, ctx.Err()
	}
	if op.Action == "discover" {
		return d.discover(ctx)
	}
	if a == nil || a.Owner != d.owner || a.Validate() != nil {
		return zero, ErrDenied
	}
	if strings.HasPrefix(op.Action, "secret-") {
		return d.secret(ctx, a, op)
	}
	curr, err := d.remote.call(ctx, request{Op: "head", Agent: a.Agent})
	if err != nil {
		return zero, err
	}
	hash := curr.Head.hash()
	var c catalog
	names := []string{}
	if len(curr.Head.Signed) > 0 {
		c, err = curr.Head.verify(a.Owner, a.Agent)
		if err != nil {
			return zero, err
		}
		names, err = c.names(a)
		if err != nil {
			return zero, err
		}
	}
	if err = d.remember(ctx, a.Agent, c, hash); err != nil {
		return zero, err
	}
	if c.Revision == 0 && op.Action != "init" {
		return zero, ErrMissing
	}
	now := d.now()
	if c.Revision != 0 && !now.Before(time.Unix(c.Expires, 0).Add(grace)) {
		return zero, ErrMissing
	}
	index := slices.Index(names, op.Name)
	switch op.Action {
	case "list":
		return summary(c, names, d.writer, now), nil
	case "get":
		if index < 0 {
			return zero, ErrMissing
		}
		b := c.Objects[index]
		err = output(ctx, op.File, func(w io.Writer) error { return d.read(ctx, a, hash, b, w) })
		if err != nil {
			return zero, err
		}
		return Result{Revision: c.Revision, Bytes: b.Size, Expires: c.Expires, Warning: summary(c, names, d.writer, now).Warning}, nil
	case "export":
		if err = d.export(ctx, a, op.File, hash, c, names); err != nil {
			return zero, err
		}
		return summary(c, names, d.writer, now), nil
	}
	if op.Revision != c.Revision {
		return zero, ErrConflict
	}
	if c.Revision > 0 && c.Writer != d.writer && op.Action != "recover" {
		return zero, ErrDenied
	}
	active := c.Expires > now.Unix()
	q := request{Agent: a.Agent, Base: hash, Op: "commit"}
	committed := false
	switch op.Action {
	case "init", "renew":
		if (op.Action == "init") != (c.Revision == 0) || op.Seconds <= 0 || op.Seconds > int64(MaxLifetime/time.Second) {
			return zero, ErrInvalid
		}
		c.Expires = now.Unix() + op.Seconds
		c.Writer = d.writer
		if c.Objects == nil {
			c.Objects = []object{}
		}
		q.Op = "renew"
	case "handoff":
		c.Writer, err = Decode(op.Node)
		if err != nil || !active || c.Writer == d.writer {
			return zero, ErrDenied
		}
		q.Op = "handoff"
	case "recover":
		if c.Writer == d.writer {
			return zero, ErrConflict
		}
		c.Writer = d.writer
		q.Op = "recover"
	case "put", "run":
		if !active || !validName(op.Name) {
			return zero, ErrDenied
		}
		if index < 0 && len(names) >= MaxItems {
			return zero, ErrQuota
		}
		remaining := d.quota - c.total()
		if index >= 0 {
			remaining += c.Objects[index].Size
		}
		var b object
		if op.Action == "run" {
			if op.Binding != "" || op.IsFile || index >= 0 && c.Objects[index].File {
				return zero, ErrDenied
			}
			var state bytes.Buffer
			if index >= 0 {
				state.Grow(int(c.Objects[index].Size))
				defer func() { clear(state.Bytes()) }()
				if err := d.read(ctx, a, hash, c.Objects[index], &state); err != nil {
					return zero, err
				}
			}
			next, e := d.execute(ctx, op, state.Bytes())
			if e != nil {
				return zero, e
			}
			defer clear(next)
			b, err = d.upload(ctx, a, hash, bytes.NewReader(next), int64(len(next)), false, remaining)
		} else {
			b, err = d.write(ctx, a, hash, op.File, op.IsFile, remaining)
		}
		if err != nil {
			return zero, err
		}
		// Finishing the parts does not publish the object. If signing or
		// commit fails, release this upload without waiting for its expiry.
		defer func() {
			if !committed {
				d.abort(ctx, a.Agent, hash, b)
			}
		}()
		if index < 0 {
			c.Objects = append(c.Objects, b)
			names = append(names, op.Name)
		} else {
			c.Objects[index] = b
		}
	case "delete":
		if !active {
			return zero, ErrDenied
		}
		if index < 0 {
			return zero, ErrMissing
		}
		names = slices.Delete(names, index, index+1)
		c.Objects = slices.Delete(c.Objects, index, index+1)
	case "erase":
		c.Objects = []object{}
		names = []string{}
		q.Op = "erase"
	default:
		return zero, ErrInvalid
	}
	c.Previous = hash
	c.Revision++
	q.Next, err = sign(a, c, names)
	if err != nil {
		return zero, err
	}
	reply, err := d.remote.call(ctx, q)
	if err != nil {
		return zero, err
	}
	if !equalRecord(q.Next, reply.Head) {
		return zero, ErrInvalid
	}
	committed = true
	if err = d.remember(ctx, a.Agent, c, q.Next.hash()); err != nil {
		return zero, err
	}
	return summary(c, names, d.writer, now), nil
}

func (d *Device) execute(ctx context.Context, op Operation, state []byte) ([]byte, error) {
	if d.Run == nil || op.Component == (digest{}) || op.Action == "secret-run" && op.Binding == "" {
		return nil, ErrDenied
	}
	program, err := readSmall(op.File, 16<<20)
	if err != nil {
		return nil, err
	}
	defer clear(program)
	if sha256.Sum256(program) != op.Component {
		return nil, ErrDenied
	}
	next, err := d.Run(ctx, program, op.Component, state, op.Binding)
	if errors.Is(err, ErrSandbox) {
		clear(next)
		return nil, ErrSandbox
	}
	if err != nil || ctx.Err() != nil || len(next) > MaxValue || (op.Binding == "") != (next != nil) {
		clear(next)
		return nil, ErrDenied
	}
	return next, nil
}

func (d *Device) write(ctx context.Context, a *storageauth.Access, base digest, path string, artifact bool, left int64) (object, error) {
	var zero object
	limit := int64(MaxValue)
	if artifact {
		limit = MaxFile
	}
	f, size, err := source(path, limit)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	return d.upload(ctx, a, base, f, size, artifact, left)
}

// A lost reply can mean the write already committed. The service requires
// the same base, writer and pending object ID before accepting an abort.
func (d *Device) abort(ctx context.Context, agent, base digest, blob object) {
	cancelCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	blob.Sum = digest{}
	_, _ = d.remote.call(cancelCtx, request{Op: "abort", Agent: agent, Base: base, Blob: blob})
}

func (d *Device) upload(ctx context.Context, a *storageauth.Access, base digest, f io.Reader, size int64, artifact bool, left int64) (object, error) {
	var zero object
	var err error
	if size > left {
		return zero, ErrQuota
	}
	b := object{File: artifact, Size: size}
	rand.Read(b.ID[:])
	q := request{Agent: a.Agent, Op: "begin", Base: base, Blob: b}
	if _, err = d.remote.call(ctx, q); err != nil {
		if ctx.Err() != nil || errors.Is(err, ErrUnavailable) {
			d.abort(ctx, a.Agent, base, b)
		}
		return zero, err
	}
	sent := false
	defer func() {
		if !sent {
			d.abort(ctx, a.Agent, base, q.Blob)
		}
	}()
	buf := make([]byte, chunkSize)
	defer clear(buf)
	h := sha256.New()
	q.Op = "part"
	for i := range b.parts() {
		part := buf[:b.length(i)-overhead]
		if _, err = io.ReadFull(f, part); err != nil {
			return zero, ErrInvalid
		}
		q.Part = i
		q.Content, err = encrypt(a, part, b.ID, uint64(i), b.Size)
		clear(part)
		if err != nil {
			return zero, err
		}
		h.Write(q.Content)
		if _, err = d.remote.call(ctx, q); err != nil {
			return zero, err
		}
	}
	if n, e := f.Read(buf[:1]); n != 0 || e != io.EOF {
		return zero, ErrInvalid
	}
	copy(b.Sum[:], h.Sum(nil))
	sent = true
	return b, nil
}

func (d *Device) read(ctx context.Context, a *storageauth.Access, base digest, b object, w io.Writer) error {
	h := sha256.New()
	for i := range b.parts() {
		r, err := d.remote.call(ctx, request{Agent: a.Agent, Op: "read", Base: base, Blob: b, Part: i})
		if err != nil {
			return err
		}
		if len(r.Content) != b.length(i) {
			return ErrInvalid
		}
		h.Write(r.Content)
		data, err := decrypt(a, r.Content, b.ID, uint64(i), b.Size)
		if err != nil {
			return err
		}
		n, err := w.Write(data)
		clear(data)
		if n != len(data) || err != nil {
			return ErrInvalid
		}
	}
	if !bytes.Equal(h.Sum(nil), b.Sum[:]) {
		return ErrInvalid
	}
	return nil
}

// Export to a fresh directory, never mixing unverified data with old files.
func (d *Device) export(ctx context.Context, a *storageauth.Access, path string, base digest, c catalog, names []string) error {
	parent := filepath.Dir(path)
	if filepath.Clean(path) != path || !privatefs.RuntimeDir(parent) {
		return ErrInvalid
	}
	temp, err := os.MkdirTemp(parent, ".bunker-export-")
	if err != nil {
		return ErrInvalid
	}
	defer os.RemoveAll(temp)
	for i, b := range c.Objects {
		if err := output(ctx, filepath.Join(temp, names[i]), func(w io.Writer) error { return d.read(ctx, a, base, b, w) }); err != nil {
			return err
		}
	}
	fd, err := privatefs.OpenDir(parent)
	if err != nil {
		return ErrInvalid
	}
	defer unix.Close(fd)
	if ctx.Err() != nil || privatefs.RenameNew(fd, filepath.Base(temp), filepath.Base(path)) != nil || unix.Fsync(fd) != nil {
		return ErrInvalid
	}
	return nil
}
