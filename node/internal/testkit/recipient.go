package testkit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

const (
	recipientPath = "/test/v1/extend-storage"
	maxBody       = 4096
	timeout       = 3 * time.Second
)

var (
	ErrDestination = errors.New("destination outside fixture")
	ErrDenied      = errors.New("storage extension denied")
	ErrConflict    = errors.New("conflicting storage extension")
	ErrUncertain   = errors.New("storage extension outcome unknown")
)

// This synthetic JSON voucher is a test of the recipient's behavior only.
// It is deliberately incompatible with the signed peer record format.
type Extension struct {
	Operation          string
	Provider           string
	Lease              string
	Audience           string
	ExpiresAt          int64
	Seconds            uint32
	MaxSpendMicrounits uint64
}

type Voucher struct {
	Extension Extension
	Signature []byte
}

func (e Extension) signingBytes() []byte {
	body, _ := json.Marshal(e) // This fixed value type has no fallible fields.
	return append([]byte("testkit/extend-storage/v1\x00"), body...)
}

func (e Extension) Sign(owner Signer) Voucher {
	return Voucher{Extension: e, Signature: owner.Sign(e.signingBytes())}
}

type Receipt struct {
	Operation  string
	AcceptedAt int64
	Seconds    uint32
}

type Fault uint8

const (
	BeforeAccept Fault = iota + 1
	AfterAccept
)

// Recipient accepts a single zero-price extension per fixture. A lost reply
// leaves the committed result available for a retry with the same voucher.
type Recipient struct {
	clock  *Clock
	key    ed25519.PublicKey
	grant  Extension
	url    string
	client *http.Client

	mu      sync.Mutex
	fault   Fault
	applied int
	digest  [sha256.Size]byte
	receipt Receipt
}

func newRecipient(t testing.TB, f *Fixture) *Recipient {
	t.Helper()
	r := &Recipient{
		clock: f.Clock,
		key:   bytes.Clone(f.Owner.Public),
		grant: Extension{
			Operation: "extend-" + f.ID,
			Provider:  "storage-" + f.ID,
			Lease:     "lease-" + f.ID,
			Audience:  f.ID,
			ExpiresAt: f.Clock.Now().Add(time.Hour).Unix(),
			Seconds:   300,
		},
	}
	// Select the listener explicitly to prevent test flags from changing the
	// bind address. Report a failed bind without a panic or a raw address.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("test recipient requires TCP loopback access")
	}
	server := &httptest.Server{
		Listener: listener,
		Config: &http.Server{
			Handler:        http.HandlerFunc(r.serve),
			ReadTimeout:    timeout,
			WriteTimeout:   timeout,
			MaxHeaderBytes: maxBody,
			ErrorLog:       log.New(io.Discard, "", 0),
		},
	}
	server.Start()
	t.Cleanup(server.Close)
	r.url = server.URL + recipientPath
	address := listener.Addr().String()
	r.client = &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DisableKeepAlives: true,
			MaxConnsPerHost:   8,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if network != "tcp" || addr != address {
					return nil, ErrDestination
				}
				return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, address)
			},
		},
	}
	return r
}

func (r *Recipient) URL() string { return r.url }

func (r *Recipient) Grant() Extension { return r.grant }

func (r *Recipient) FailOnce(at Fault) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fault = at
}

func (r *Recipient) Applied() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.applied
}

func (r *Recipient) serve(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost || req.RequestURI != recipientPath {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxBody))
	var v Voucher
	if err != nil || json.Unmarshal(data, &v) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// Reject duplicate, reordered, omitted and unknown fields.
	encoded, err := json.Marshal(v)
	if err != nil || !bytes.Equal(encoded, data) || !ed25519.Verify(r.key, v.Extension.signingBytes(), v.Signature) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	receipt, status := r.accept(v.Extension, sha256.Sum256(data))
	w.WriteHeader(status)
	if status == http.StatusOK {
		_ = json.NewEncoder(w).Encode(receipt)
	}
}

func (r *Recipient) accept(e Extension, digest [sha256.Size]byte) (Receipt, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	g := r.grant
	now := r.clock.Now().Unix()
	if e.Operation != g.Operation || e.Provider != g.Provider || e.Audience != g.Audience ||
		e.Lease != g.Lease || e.MaxSpendMicrounits != 0 || e.Seconds == 0 || e.Seconds > g.Seconds ||
		e.ExpiresAt > g.ExpiresAt || now >= e.ExpiresAt {
		return Receipt{}, http.StatusForbidden
	}
	if r.applied != 0 {
		if digest != r.digest {
			return Receipt{}, http.StatusConflict
		}
		return r.receipt, http.StatusOK
	}
	fault := r.fault
	r.fault = 0
	if fault == BeforeAccept {
		return Receipt{}, http.StatusServiceUnavailable
	}
	r.digest = digest
	r.receipt = Receipt{Operation: e.Operation, AcceptedAt: now, Seconds: e.Seconds}
	r.applied++
	if fault == AfterAccept {
		return Receipt{}, http.StatusServiceUnavailable
	}
	return r.receipt, http.StatusOK
}

// Deliver rejects untrusted input before parsing a URL or resolving a name.
// Its errors never include caller-provided data, URLs or server diagnostics.
func (r *Recipient) Deliver(ctx context.Context, destination string, v Voucher) (Receipt, error) {
	if destination != r.url {
		return Receipt{}, ErrDestination
	}
	if err := ctx.Err(); err != nil {
		return Receipt{}, err
	}
	data, err := json.Marshal(v)
	if err != nil || len(data) > maxBody {
		return Receipt{}, ErrDenied
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url, bytes.NewReader(data))
	if err != nil {
		return Receipt{}, ErrDenied
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return Receipt{}, ErrUncertain
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusForbidden, http.StatusBadRequest:
		return Receipt{}, ErrDenied
	case http.StatusConflict:
		return Receipt{}, ErrConflict
	case http.StatusOK:
		var receipt Receipt
		if json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&receipt) == nil &&
			receipt.Operation == v.Extension.Operation && receipt.Seconds == v.Extension.Seconds {
			return receipt, nil
		}
	}
	return Receipt{}, ErrUncertain
}
