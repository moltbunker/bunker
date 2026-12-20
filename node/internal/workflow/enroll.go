package workflow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
	"golang.org/x/sys/unix"
)

var alias = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")

type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now() }

// Scope is the exact public commitment signed into the head and direct
// grant. Only the trusted connector knows the underlying target or secrets.
func (b Binding) Scope() (policy.Scope, error) {
	if (b.Name != Model && b.Name != Email && b.Name != Repository) || !alias.MatchString(b.Target) ||
		!records.ValidIssuer(b.Recipient[:]) || len(b.Certificate) == 0 || len(b.Certificate) > 8192 {
		return policy.Scope{}, ErrDenied
	}
	resource, err := records.Canonical([]any{"bunker/workflow-resource", 1, b.Name, b.Target})
	if err != nil {
		return policy.Scope{}, ErrDenied
	}
	destination, err := records.Canonical([]any{"bunker/workflow-destination", 1, b.Name, b.Recipient, sha256.Sum256(b.Certificate)})
	if err != nil {
		return policy.Scope{}, ErrDenied
	}
	return policy.Scope{Binding: b.Name, Operation: policy.Workflow, Class: policy.OwnerPrivate,
		Resource: sha256.Sum256(resource), Destination: sha256.Sum256(destination)}, nil
}

func readPrivate(dir, name string, limit int64) ([]byte, error) {
	path := filepath.Join(dir, name)
	var before, opened, after unix.Stat_t
	safe := func(st *unix.Stat_t) bool {
		return st.Uid == uint32(os.Geteuid()) && st.Nlink == 1 && st.Mode&unix.S_IFMT == unix.S_IFREG &&
			(st.Mode&07777 == 0600 || st.Mode&07777 == 0400) && st.Size > 0 && st.Size <= limit &&
			st.Dev == before.Dev && st.Ino == before.Ino && st.Size == before.Size
	}
	if unix.Lstat(path, &before) != nil || !safe(&before) {
		return nil, ErrDenied
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, ErrDenied
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if unix.Fstat(fd, &opened) != nil || !safe(&opened) || !privateFile(f) {
		return nil, ErrDenied
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != before.Size || unix.Lstat(path, &after) != nil || !safe(&after) {
		clear(data)
		return nil, ErrDenied
	}
	return data, nil
}

// Open runs on the trusted owner Mac under the exclusive profile lock.
// Both files are operator-provisioned. A missing key is never regenerated.
func Open(ctx context.Context, dir string, store *storage.Store, owner identity.Owner, audience [32]byte, pin [32]byte) (*Service, error) {
	if ctx.Err() != nil || store == nil || pin == [32]byte{} || !privateDirectory(dir) {
		return nil, ErrDenied
	}
	raw, err := readPrivate(dir, "workflow.cbor", 65536)
	if err != nil || sha256.Sum256(raw) != pin {
		return nil, ErrDenied
	}
	e, err := records.DecodeUnsigned[Enrollment](raw)
	if err != nil || !owner.Matches(e.Network, e.Owner) || e.Audience != audience {
		return nil, ErrDenied
	}
	secret, err := readPrivate(dir, "workflow.key", 32)
	defer clear(secret)
	if err != nil || len(secret) != 32 || [32]byte(secret) == [32]byte{} || sha256.Sum256(secret) != e.KeyHash {
		return nil, ErrDenied
	}
	service, err := authorize(ctx, dir, e, wallClock{})
	if err != nil {
		return nil, err
	}
	service.journal, err = store.Workflows(pin, [32]byte(secret))
	if err != nil {
		return nil, ErrUnavailable
	}
	return service, nil
}

func authorize(ctx context.Context, dir string, e Enrollment, clock policy.Clock) (*Service, error) {
	if e.Domain != "bunker/workflow-enrollment" || e.Version != 1 || !records.ValidIssuer(e.Subject[:]) ||
		e.Subject == e.Owner || e.Subject == e.Audience || len(e.Bindings) < 1 || len(e.Bindings) > 3 || len(e.Policy) > 16384 {
		return nil, ErrDenied
	}
	anchor := policy.Anchor{Network: e.Network, Owner: e.Owner, Audience: e.Audience, Generation: e.Generation, Head: e.Head}
	eval, err := policy.Load(anchor, e.Policy, clock)
	if err != nil {
		return nil, ErrDenied
	}
	s := &Service{anchor: anchor, subject: e.Subject, clock: clock, policy: eval,
		bindings: make(map[string]*connector), slots: make(chan struct{}, 4), review: make(chan struct{}, 1),
		scheduling: make(chan struct{}, 1), wake: make(chan struct{}, 1)}
	seen := map[policy.Key]bool{e.Subject: true, e.Owner: true, e.Audience: true}
	for _, b := range e.Bindings {
		scope, err := b.Scope()
		if err != nil || seen[b.Recipient] || s.bindings[b.Name] != nil || len(b.Grant) == 0 || len(b.Grant) > 4096 {
			return nil, ErrDenied
		}
		seen[b.Recipient] = true
		cert, err := x509.ParseCertificate(b.Certificate)
		name := b.Name + ".bunker.invalid"
		if err != nil || cert.IsCA || cert.VerifyHostname(name) != nil || !bytes.Equal(cert.Raw, b.Certificate) {
			return nil, ErrDenied
		}
		roots := x509.NewCertPool()
		roots.AddCert(cert)
		// Default verification plus an exact leaf pin. Never use system roots,
		// an address in a request, a proxy, redirects or HTTP retries.
		cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: name, Time: clock.Now,
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) != 1 || !state.PeerCertificates[0].Equal(cert) {
					return ErrDenied
				}
				return nil
			}}
		c := &connector{scope: scope, grant: bytes.Clone(b.Grant), target: b.Target, path: filepath.Join(dir, b.Name+".sock"), recipient: b.Recipient, tls: cfg}
		if len(c.path) > 102 {
			return nil, ErrDenied
		}
		if eval.ValidateWorkflowEnrollment(ctx, e.Subject, scope, c.grant) != nil {
			return nil, ErrDenied
		}
		s.bindings[b.Name] = c
	}
	return s, nil
}
