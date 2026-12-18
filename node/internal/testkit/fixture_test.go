package testkit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/testkit"
)

func TestIndependentFixtures(t *testing.T) {
	a, b := testkit.New(t), testkit.New(t)
	if a.ID == b.ID || a.Profile == b.Profile || a.Recipient.URL() == b.Recipient.URL() ||
		a.Recipient.Grant().Operation == b.Recipient.Grant().Operation || bytes.Equal(a.Owner.Public, b.Owner.Public) {
		t.Fatal("duplicate fixture resource")
	}
	a.Clock.Advance(time.Minute)
	if a.Clock.Now().Sub(b.Clock.Now()) != time.Minute {
		t.Fatal("shared clock")
	}
	for _, pair := range [][2]*testkit.Fixture{{a, b}, {b, a}} {
		t.Run("isolated", func(t *testing.T) {
			t.Parallel()
			f, other := pair[0], pair[1]
			info, err := os.Stat(f.Profile)
			if err != nil || info.Mode().Perm() != 0o700 {
				t.Fatal("invalid profile permissions")
			}
			path := filepath.Join(f.Profile, "marker")
			if err := os.WriteFile(path, []byte(f.ID), 0o600); err != nil {
				t.Fatal("write profile marker")
			}
			v := f.Recipient.Grant().Sign(f.Owner)
			if _, err := f.Recipient.Deliver(t.Context(), f.Recipient.URL(), v); err != nil {
				t.Fatal(err)
			}
			if _, err := other.Recipient.Deliver(t.Context(), other.Recipient.URL(), v); !errors.Is(err, testkit.ErrDenied) {
				t.Fatal("cross-fixture voucher accepted")
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != f.ID {
				t.Fatal("unexpected data in isolated profile")
			}
		})
	}
}

func TestRefuseOtherDestinations(t *testing.T) {
	a, b := testkit.New(t), testkit.New(t)
	r := a.Recipient
	v := r.Grant().Sign(a.Owner)
	const token = "SYNTHETIC_REDACTION_MARKER"
	for _, dst := range []string{
		"https://example.invalid/" + token,
		"http://192.0.2.1/" + token,
		r.URL() + "?private=" + token,
		b.Recipient.URL(),
		"file:///" + token,
	} {
		if _, err := r.Deliver(t.Context(), dst, v); err != testkit.ErrDestination || strings.Contains(err.Error(), token) {
			t.Fatal("unapproved destination or unredacted message")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := r.Deliver(ctx, r.URL(), v); !errors.Is(err, context.Canceled) {
		t.Fatal("did not respect pre-cancellation")
	}
	if r.Applied() != 0 || b.Recipient.Applied() != 0 {
		t.Fatal("unexpected effect")
	}
}

func TestRetryAroundAcceptance(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fault   testkit.Fault
		applied int
	}{
		{"before", testkit.BeforeAccept, 0},
		{"after", testkit.AfterAccept, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := testkit.New(t)
			r := f.Recipient
			v := r.Grant().Sign(f.Owner)
			r.FailOnce(tc.fault)
			when := f.Clock.Now()
			if _, err := r.Deliver(t.Context(), r.URL(), v); !errors.Is(err, testkit.ErrUncertain) || r.Applied() != tc.applied {
				t.Fatal("incorrect state around acceptance")
			}
			f.Clock.Advance(time.Minute)
			if tc.applied == 0 {
				when = f.Clock.Now()
			}
			want := testkit.Receipt{Operation: v.Extension.Operation, AcceptedAt: when.Unix(), Seconds: v.Extension.Seconds}
			for range 2 {
				got, err := r.Deliver(t.Context(), r.URL(), v)
				if err != nil || got != want || r.Applied() != 1 {
					t.Fatal("retry changed receipt or effect count")
				}
			}
			changed := r.Grant()
			changed.Seconds--
			if _, err := r.Deliver(t.Context(), r.URL(), changed.Sign(f.Owner)); !errors.Is(err, testkit.ErrConflict) || r.Applied() != 1 {
				t.Fatal("conflicting retry accepted")
			}
		})
	}
}

func TestConcurrentRedemption(t *testing.T) {
	f := testkit.New(t)
	r := f.Recipient
	v := r.Grant().Sign(f.Owner)
	t.Run("race", func(t *testing.T) {
		for range 8 {
			t.Run("sender", func(t *testing.T) {
				t.Parallel()
				got, err := r.Deliver(t.Context(), r.URL(), v)
				if err != nil || got.Operation != v.Extension.Operation || got.Seconds != v.Extension.Seconds {
					t.Fatal("no stable response")
				}
			})
		}
	})
	if r.Applied() != 1 {
		t.Fatal("duplicate effect")
	}
}

func TestEnforceScopeAtRecipient(t *testing.T) {
	f := testkit.New(t)
	r := f.Recipient
	reject := func(v testkit.Voucher) {
		t.Helper()
		if _, err := r.Deliver(t.Context(), r.URL(), v); !errors.Is(err, testkit.ErrDenied) || r.Applied() != 0 {
			t.Fatal("accepted invalid voucher")
		}
	}
	for _, change := range []func(*testkit.Extension){
		func(e *testkit.Extension) { e.Operation += "other" },
		func(e *testkit.Extension) { e.Audience += "other" },
		func(e *testkit.Extension) { e.Provider += "other" },
		func(e *testkit.Extension) { e.Lease += "other" },
		func(e *testkit.Extension) { e.ExpiresAt++ },
		func(e *testkit.Extension) { e.Seconds++ },
		func(e *testkit.Extension) { e.Seconds = 0 },
		func(e *testkit.Extension) { e.MaxSpendMicrounits = 1 },
		func(e *testkit.Extension) { e.Lease = strings.Repeat("x", 8192) },
	} {
		e := r.Grant()
		change(&e)
		reject(e.Sign(f.Owner))
	}
	reject(r.Grant().Sign(testkit.NewSigner(t)))
	v := r.Grant().Sign(f.Owner)
	v.Extension.Seconds--
	reject(v)
	f.Clock.Advance(time.Hour)
	reject(r.Grant().Sign(f.Owner))
}

func TestBoundedStrictReceiver(t *testing.T) {
	f := testkit.New(t)
	r := f.Recipient
	data, err := json.Marshal(r.Grant().Sign(f.Owner))
	if err != nil {
		t.Fatal("cannot generate fixture")
	}
	client := http.Client{
		Timeout:       3 * time.Second,
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for _, body := range []string{
		"malformed",
		string(data) + string(data),
		`{"extra":true,` + string(data[1:]),
		`{"Signature":null,` + string(data[1:]),
		strings.Repeat(" ", 8192) + string(data),
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, r.URL(), strings.NewReader(body))
		if err != nil {
			t.Fatal("create test request")
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal("test request failed")
		}
		res.Body.Close()
		if res.StatusCode < 400 || r.Applied() != 0 {
			t.Fatal("malformed fixture accepted")
		}
	}
}

// Independently check the shared golden answers against the corpus with no
// dependency on the guest implementation or a provider-provided digest.
func TestPaperReference(t *testing.T) {
	data, err := os.ReadFile("../../../tests/fixtures/papers.tsv")
	if err != nil || len(data) == 0 || data[len(data)-1] != '\n' {
		t.Fatal("invalid fixture corpus")
	}
	papers := make(map[string]string)
	for line := range strings.SplitSeq(string(data[:len(data)-1]), "\n") {
		id, title, ok := strings.Cut(line, "\t")
		if !ok || id == "" || title == "" || papers[id] != "" {
			t.Fatal("invalid fixture row")
		}
		papers[id] = title
	}
	var cases []struct {
		Route, Input   string
		Reply, Failure *string
	}
	golden, err := os.ReadFile("../../../tests/fixtures/papers.json")
	if err != nil || json.Unmarshal(golden, &cases) != nil || len(cases) == 0 {
		t.Fatal("invalid fixture queries")
	}
	for i, tc := range cases {
		var reply, failure string
		switch tc.Route {
		case "search":
			query := strings.ToLower(strings.TrimSpace(tc.Input))
			var ids []string
			for id, title := range papers {
				if query != "" && strings.Contains(strings.ToLower(title), query) {
					ids = append(ids, id)
				}
			}
			slices.Sort(ids)
			reply = strings.Join(ids, "\n")
		case "document":
			reply = papers[tc.Input]
			if reply == "" {
				failure = "unsupported"
			}
		default:
			failure = "unsupported"
		}
		if (tc.Reply == nil) == (tc.Failure == nil) ||
			(failure == "" && (tc.Reply == nil || reply != *tc.Reply)) ||
			(failure != "" && (tc.Failure == nil || failure != *tc.Failure)) {
			t.Errorf("wrong paper reference response at case %d", i)
		}
	}
}
