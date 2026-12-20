//go:build (darwin && cgo) || linux

package agentstore

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/secretstore"
	"bunker.local/node/internal/storageauth"
)

// SecretInfo omits the value and the connector address. Active represents
// local policy at listing time. Each use also authenticates the peer.
type SecretInfo struct {
	Name    string `json:"name"`
	Node    string `json:"node,omitempty"`
	Binding string `json:"binding,omitempty"`
	Until   int64  `json:"until,omitempty"`
	Active  bool   `json:"active"`
}

func (d *Device) secretTarget(agent, node digest, binding string) (string, bool) {
	if d.tls == nil || d.tls.InsecureSkipVerify || d.tls.RootCAs == nil || !secretstore.ValidName(binding) {
		return "", false
	}
	for _, c := range d.connectors {
		if c.Agent == Encode(agent) && c.Node == Encode(node) && c.Binding == binding && privateAddress(c.Address) {
			return c.Address, true
		}
	}
	return "", false
}

// Reject unrelated fields so a single command cannot combine operations
// or smuggle an address, file or duration into a use request.
func secretArgs(op Operation) (digest, error) {
	var node digest
	if op.IsFile || op.Revision != 0 || (op.Action != "secret-grant" && op.Seconds != 0) ||
		(op.Action != "secret-set" && op.File != "") || (op.Action != "secret-list" && !secretstore.ValidName(op.Name)) {
		return node, ErrInvalid
	}
	switch op.Action {
	case "secret-grant", "secret-use":
		if !secretstore.ValidName(op.Binding) || op.Action == "secret-grant" && (op.Seconds <= 0 || op.Seconds > int64(secretstore.MaxGrant/time.Second)) {
			return node, ErrInvalid
		}
		return Decode(op.Node)
	case "secret-list":
		if op.Name != "" {
			return node, ErrInvalid
		}
	case "secret-set":
		if op.File == "" {
			return node, ErrInvalid
		}
	case "secret-revoke", "secret-remove":
	default:
		return node, ErrInvalid
	}
	if op.Node != "" || op.Binding != "" {
		return node, ErrInvalid
	}
	return node, nil
}

// Do has checked the owner and storage certificate and holds the device
// gate. These operations never send a catalog request to a storage member.
func (d *Device) secret(ctx context.Context, a *storageauth.Access, op Operation) (Result, error) {
	var out Result
	if err := ctx.Err(); err != nil {
		return out, err
	}
	args := op
	if op.Action == "secret-run" {
		if !policy.ValidBinding(op.Binding) || op.File == "" {
			return out, ErrInvalid
		}
		args.Action, args.File = "secret-use", ""
	}
	node, err := secretArgs(args)
	if err != nil {
		return out, err
	}
	addr, allowed := d.secretTarget(a.Agent, node, op.Binding)
	if node != (digest{}) && !allowed {
		return out, ErrDenied
	}
	root := filepath.Join(d.profile, "secrets")
	dir := filepath.Join(root, Encode(a.Owner)+"-"+Encode(a.Agent))
	if privateDir(root) != nil || privateDir(dir) != nil {
		return out, ErrInvalid
	}
	s, err := secretstore.OpenContext(ctx, dir, a.Owner, a.Agent, a.Local, d.now)
	if err != nil {
		return out, secretError(ctx, err)
	}
	defer s.Close()
	switch op.Action {
	case "secret-set":
		value, e := readSmall(op.File, secretstore.MaxValueBytes)
		if e != nil {
			return out, ErrInvalid
		}
		defer clear(value)
		err = s.Put(ctx, op.Name, value)
	case "secret-list":
		items, e := s.List(ctx)
		if e != nil {
			return out, secretError(ctx, e)
		}
		for _, i := range items {
			info := SecretInfo{Name: i.Name}
			if i.Binding != "" {
				_, ok := d.secretTarget(a.Agent, i.Node, i.Binding)
				info.Node, info.Binding, info.Until = Encode(i.Node), i.Binding, i.Until.Unix()
				info.Active = i.Active && ok
			}
			out.Secrets = append(out.Secrets, info)
		}
	case "secret-remove":
		err = s.Remove(ctx, op.Name)
	case "secret-grant":
		err = s.Grant(ctx, op.Name, node, op.Binding, d.now().Add(time.Duration(op.Seconds)*time.Second))
	case "secret-revoke":
		err = s.Revoke(ctx, op.Name)
	case "secret-run", "secret-use":
		if op.Action == "secret-run" {
			// Check the exact grant before starting a worker. Release the
			// vault lock during execution so a concurrent revoke can win.
			items, e := s.List(ctx)
			if e != nil {
				return out, secretError(ctx, e)
			}
			if !slices.ContainsFunc(items, func(i secretstore.Info) bool {
				return i.Active && i.Name == op.Name && i.Node == node && i.Binding == op.Binding
			}) {
				return out, ErrDenied
			}
			if _, e := d.execute(ctx, op, nil); e != nil {
				return out, e
			}
		}
		// Re-read the grant after a guest proposal, including its expiry.
		err = s.Use(ctx, op.Name, node, op.Binding, func(peer digest) bool {
			target, ok := d.secretTarget(a.Agent, peer, op.Binding)
			return ok && target == addr
		}, func(value []byte) error {
			return d.sendSecret(ctx, addr, node, op.Binding, value)
		})
	default:
		return out, ErrInvalid
	}
	return out, secretError(ctx, err)
}

func secretError(ctx context.Context, err error) error {
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, secretstore.ErrInvalid):
		return ErrInvalid
	case errors.Is(err, secretstore.ErrCapacity):
		return ErrQuota
	case errors.Is(err, secretstore.ErrMissing):
		return ErrMissing
	default:
		return ErrDenied
	}
}

// A transport may still have the body after Do returns, especially on
// cancellation. Detach it before the store clears the supervised bytes.
type secretBody struct {
	mu   sync.Mutex
	data []byte
}

func (b *secretBody) Read(dst []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.data) == 0 {
		return 0, io.EOF
	}
	n := copy(dst, b.data)
	b.data = b.data[n:]
	return n, nil
}

func (b *secretBody) Close() error {
	b.mu.Lock()
	b.data = nil
	b.mu.Unlock()
	return nil
}

func (d *Device) sendSecret(ctx context.Context, addr string, node digest, binding string, value []byte) error {
	// Allow the HTTPS transport to verify the configured IP and CA first.
	// A trusted CA alone cannot select a different node for this grant.
	tc := d.tls.Clone()
	tc.ServerName = ""
	previous := tc.VerifyConnection
	tc.VerifyConnection = func(c tls.ConnectionState) error {
		if len(c.VerifiedChains) == 0 || len(c.PeerCertificates) == 0 || sha256.Sum256(c.PeerCertificates[0].RawSubjectPublicKeyInfo) != node {
			return ErrDenied
		}
		if previous != nil {
			return previous(c)
		}
		return nil
	}
	// No redirects, retries, pooled connections or response data. The
	// transport has no proxy and the POST body has no GetBody replay method.
	cl := httpClient(tc)
	cl.Timeout = 10 * time.Second
	defer cl.CloseIdleConnections()
	body := &secretBody{data: value}
	defer body.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+"/v1/use/"+binding, body)
	if err != nil {
		return ErrDenied
	}
	req.ContentLength = int64(len(value))
	req.Close = true
	req.Header.Set("Content-Type", "application/octet-stream")
	res, err := cl.Do(req)
	if err != nil {
		return ErrDenied
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		return ErrDenied
	}
	return nil
}
