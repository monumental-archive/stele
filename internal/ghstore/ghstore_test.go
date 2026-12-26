package ghstore_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/snappy"

	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/ghstore"
	"github.com/monumental-archive/stele/internal/verify"
)

const digest = "1111111111111111111111111111111111111111111111111111111111111111"

func client(t *testing.T, handler http.HandlerFunc) (*ghstore.Client, *atomic.Int32) {
	t.Helper()

	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		handler(w, r)
	}))
	t.Cleanup(srv.Close)

	return &ghstore.Client{
		Base:  srv.URL,
		Token: "tok",
		HTTP:  srv.Client(),
		Sleep: noWait,
	}, &calls
}

func TestBundles(t *testing.T) {
	t.Parallel()

	c, calls := client(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Path; got != "/repos/acme/widget/attestations/sha256:"+digest {
			t.Errorf("path = %q", got)
		}

		if got := r.Header.Get("Authorization"); got != "Bearer tok" {
			t.Errorf("auth = %q", got)
		}

		// The envelope carries fields this tool does not model —
		// lenient by design for a foreign schema.
		//nolint:errcheck // test server write
		w.Write([]byte(`{"attestations": [{"bundle": {"a": 1}, "bundle_url": "x"}, {"bundle": {"b": 2}}]}`))
	})

	got, err := c.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceMayPass)
	if err != nil {
		t.Fatalf("Bundles = %v", err)
	}

	if len(got) != 2 || string(got[0].Bundle) != `{"a": 1}` {
		t.Errorf("Bundles = %v", got)
	}

	if got[0].URI == "" || !strings.Contains(got[0].URI, "sha256:") {
		t.Errorf("URI = %q, want the fetch address", got[0].URI)
	}

	if calls.Load() != 1 {
		t.Errorf("calls = %d, want 1", calls.Load())
	}
}

func TestBundlesRetries(t *testing.T) {
	t.Parallel()

	t.Run("404 then success", func(t *testing.T) {
		t.Parallel()

		// A dedicated server whose first answer is the propagation 404.
		var n atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if n.Add(1) == 1 {
				http.Error(w, "not yet", http.StatusNotFound)

				return
			}

			w.Write([]byte(`{"attestations": [{"bundle": {}}]}`)) //nolint:errcheck // test server write
		}))
		t.Cleanup(srv.Close)

		cl := &ghstore.Client{Base: srv.URL, HTTP: srv.Client(), Sleep: noWait}

		got, err := cl.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceMayPass)
		if err != nil || len(got) != 1 {
			t.Errorf("Bundles = %v, %v — want the retry to succeed", got, err)
		}

		if n.Load() != 2 {
			t.Errorf("calls = %d, want 2", n.Load())
		}
	})

	t.Run("empty store is an error after all attempts", func(t *testing.T) {
		t.Parallel()

		c, calls := client(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(`{"attestations": []}`)) //nolint:errcheck // test server write
		})

		_, err := c.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceMayPass)
		if err == nil || !strings.Contains(err.Error(), "no attestations") {
			t.Errorf("Bundles = %v, want the empty-store refusal", err)
		}

		if calls.Load() != 5 {
			t.Errorf("calls = %d, want all attempts", calls.Load())
		}

		// The other direction of stele#216: a caller branching on the
		// credential must not catch the empty store here.
		if errors.Is(err, gh.ErrForbidden) {
			t.Error("an empty store typed as a refusal — that is the other fact")
		}
	})

	t.Run("server error surfaces as status", func(t *testing.T) {
		t.Parallel()

		c, _ := client(t, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "secret prose", http.StatusInternalServerError)
		})

		_, err := c.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceMayPass)
		if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
			t.Errorf("Bundles = %v, want the status", err)
		}

		if err != nil && strings.Contains(err.Error(), "secret prose") {
			t.Error("the server-controlled body leaked into the error")
		}
	})

	t.Run("garbage envelope is refused", func(t *testing.T) {
		t.Parallel()

		c, _ := client(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(`not json`)) //nolint:errcheck // test server write
		})

		_, err := c.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceMayPass)
		if err == nil || !strings.Contains(err.Error(), "page 1: jsonx: decode") {
			t.Errorf("Bundles = %v, want the decode refusal", err)
		}
	})
}

// TestPropagationSignalIsUnchanged holds the boundary stele#216 drew
// from the other side: the 404 that a just-published attestation
// answers with is the reason the ladder exists, so it still rides every
// attempt and is still typed as no refusal at all.
func TestPropagationSignalIsUnchanged(t *testing.T) {
	t.Parallel()

	c, calls := client(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not yet", http.StatusNotFound)
	})

	_, err := c.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceMayPass)
	if err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("Bundles = %v, want the propagation refusal", err)
	}

	if calls.Load() != 5 {
		t.Errorf("calls = %d, want all attempts — 404 is the propagation signal", calls.Load())
	}

	if errors.Is(err, gh.ErrForbidden) {
		t.Error("a 404 typed as a refusal — the propagation signal is not one")
	}
}

// TestAnEmptyStoreIsAnAnswer: a store that holds nothing says so by type,
// whether it lists nothing or answers 404, and one that could not be read
// does not: a caller with evidence of its own goes on from the first alone.
func TestAnEmptyStoreIsAnAnswer(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name   string
		status int
		body   string
		empty  bool
		// calls is how often a caller that takes an absence asks.
		calls int
	}{
		{"a listing of nothing", http.StatusOK, `{"attestations": []}`, true, 1},
		{"a digest not listed", http.StatusNotFound, `{}`, true, 1},
		{"a store that is down", http.StatusServiceUnavailable, `{}`, false, ghstore.DefaultAttempts},
		{"a store this run may not read", http.StatusForbidden, `{}`, false, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			c, calls := client(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				//nolint:errcheck // test server write
				w.Write([]byte(tt.body))
			})

			if _, err := c.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceIsAnswer); err == nil ||
				errors.Is(err, verify.ErrNothingStored) != tt.empty {
				t.Errorf("Bundles = %v, want an empty store named as one: %v", err, tt.empty)
			}

			if int(calls.Load()) != tt.calls {
				t.Errorf("the store was asked %d time(s), want %d", calls.Load(), tt.calls)
			}
		})
	}
}

// TestBundlesFailFast pins the auditor stance (#19 item 4): a
// one-attempt budget makes exactly one call — a wrong digest refuses
// now instead of riding the propagation ladder.
func TestBundlesFailFast(t *testing.T) {
	t.Parallel()

	c, calls := client(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	c.Attempts = 1

	if _, err := c.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceMayPass); err == nil {
		t.Fatal("an empty store did not refuse")
	}

	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want exactly 1 — fail fast means one look", calls.Load())
	}
}

// TestNewDefaults pins the constructor's stance: the public API, the
// documented retry budget, a bounded HTTP client and a real clock —
// a caller that takes the default gets the propagation ladder, not a
// zero-valued client that would panic on the first Sleep.
func TestNewDefaults(t *testing.T) {
	t.Parallel()

	c := ghstore.New("tok")

	if c.Base != "https://api.github.com" {
		t.Errorf("Base = %q, want the public API", c.Base)
	}

	if c.Token != "tok" {
		t.Errorf("Token = %q, want the one passed in", c.Token)
	}

	if c.Attempts != ghstore.DefaultAttempts {
		t.Errorf("Attempts = %d, want DefaultAttempts (%d)", c.Attempts, ghstore.DefaultAttempts)
	}

	if c.HTTP == nil || c.HTTP.Timeout == 0 {
		t.Errorf("HTTP = %+v, want a client with a timeout", c.HTTP)
	}

	if c.Sleep == nil {
		t.Fatal("Sleep is nil — the retry ladder would panic on its first backoff")
	}
}

// TestBundlesTransportFailures covers the three ways one fetch can
// fail before a status code exists: the URL never becomes a request,
// the connection never happens, and the body never finishes. Each is
// a fault, and each must surface as a refusal rather than an empty
// bundle list read as "nothing attested".
func TestBundlesTransportFailures(t *testing.T) {
	t.Parallel()

	t.Run("an unbuildable URL is refused", func(t *testing.T) {
		t.Parallel()

		// DEL is a control character net/url refuses, so the request
		// never exists to be sent.
		c := &ghstore.Client{Base: "http://example\x7f.invalid", HTTP: http.DefaultClient, Sleep: noWait}

		_, err := c.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceMayPass)
		if err == nil || !strings.Contains(err.Error(), "build request") {
			t.Fatalf("Bundles = %v, want the build-request refusal", err)
		}
	})

	t.Run("a dead endpoint is refused", func(t *testing.T) {
		t.Parallel()

		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		base, cl := srv.URL, srv.Client()
		srv.Close() // nothing listens now: the dial fails

		c := &ghstore.Client{Base: base, HTTP: cl, Sleep: noWait}

		_, err := c.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceMayPass)
		if err == nil || !strings.Contains(err.Error(), "connection refused") {
			t.Fatalf("Bundles = %v, want the fetch refusal", err)
		}
	})

	t.Run("a truncated body is refused", func(t *testing.T) {
		t.Parallel()

		// A response that promises more bytes than it delivers: the
		// read fails mid-envelope, which must never be read as an
		// empty attestation list.
		c, _ := client(t, func(w http.ResponseWriter, _ *http.Request) {
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				t.Error("the test server's ResponseWriter cannot be hijacked")

				return
			}

			conn, _, err := hijacker.Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)

				return
			}
			defer conn.Close() //nolint:errcheck // the test server's socket

			//nolint:errcheck // test server write
			conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n{\"attestations\":"))
		})

		_, err := c.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceMayPass)
		if err == nil || !strings.Contains(err.Error(), "read") {
			t.Fatalf("Bundles = %v, want the read refusal", err)
		}
	})
}

// The scripted rate-limit refusals, one per marker the classifier
// reads, plus the refusal that carries none of them.
const secondaryLimitBody = `{"message":"You have exceeded a secondary rate limit. ` +
	`Please wait a few minutes before you try again.",` +
	`"documentation_url":"https://docs.github.com/rest/overview/` +
	`rate-limits-for-the-rest-api#about-secondary-rate-limits"}`

func retryAfter403(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "60")
	w.WriteHeader(http.StatusForbidden)
}

func remainingZero403(w http.ResponseWriter) {
	w.Header().Set("X-Ratelimit-Remaining", "0")
	w.WriteHeader(http.StatusForbidden)
}

func secondaryLimit403(w http.ResponseWriter) {
	w.WriteHeader(http.StatusForbidden)
	//nolint:errcheck // test server write
	w.Write([]byte(secondaryLimitBody))
}

// primaryLimit403 is the whole primary-limit refusal (stele#339): a
// 403 carrying the five x-ratelimit-* headers GitHub's REST rate-limit
// page documents, remaining at 0
// (https://docs.github.com/rest/using-the-rest-api/rate-limits-for-the-rest-api,
// read 2026-11-15). That page shows no example body; this message is
// the one GitHub's earlier REST overview printed, and it carries no
// marker. internal/gh's TestAttestationStoreThrottleIsTyped holds the
// same response against the walk's reader.
func primaryLimit403(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("X-Ratelimit-Limit", "60")
	h.Set("X-Ratelimit-Remaining", "0")
	h.Set("X-Ratelimit-Used", "60")
	h.Set("X-Ratelimit-Reset", "1377013266")
	h.Set("X-Ratelimit-Resource", "core")
	w.WriteHeader(http.StatusForbidden)
	//nolint:errcheck // test server write
	w.Write([]byte(`{"message":"API rate limit exceeded for xxx.xxx.xxx.xxx. (But here's the good news:` +
		` Authenticated requests get a higher rate limit. Check out the documentation for more details.)",` +
		`"documentation_url":"https://docs.github.com/rest/overview/rate-limits-for-the-rest-api"}`))
}

// secondaryLimitWhole403 is the secondary-limit refusal as measured
// 2026-08-20 and quoted in internal/gh's Throttled comment: the
// primary budget NOT spent (4799 of 5000 left), the body naming the
// secondary limit.
func secondaryLimitWhole403(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("X-Ratelimit-Limit", "5000")
	h.Set("X-Ratelimit-Remaining", "4799")
	h.Set("X-Ratelimit-Resource", "core")
	secondaryLimit403(w)
}

// healthyBudget403 is a credential refusal on a healthy budget: a
// remaining counter that is not exhausted is no marker.
func healthyBudget403(w http.ResponseWriter) {
	w.Header().Set("X-Ratelimit-Remaining", "4799")
	bare403(w)
}

func bare403(w http.ResponseWriter) {
	http.Error(w, "Resource not accessible by personal access token", http.StatusForbidden)
}

func unauthorized401(w http.ResponseWriter) {
	http.Error(w, "Bad credentials", http.StatusUnauthorized)
}

// throttleProbe is the store's ladder under a scripted rate limit: the
// reads it made, and the pauses it took between them.
type throttleProbe struct {
	client *ghstore.Client
	calls  atomic.Int32
	waits  []time.Duration
}

// newThrottleProbe refuses the first `refuse` reads, then serves a
// real bundle list.
func newThrottleProbe(t *testing.T, refuse int32, respond func(http.ResponseWriter)) *throttleProbe {
	t.Helper()

	p := &throttleProbe{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if p.calls.Add(1) <= refuse {
			respond(w)

			return
		}

		w.Write([]byte(`{"attestations": [{"bundle": {}}]}`)) //nolint:errcheck // test server write
	}))
	t.Cleanup(srv.Close)

	p.client = &ghstore.Client{
		Base: srv.URL,
		HTTP: srv.Client(),
		// The clock is the assertion: honouring the host's own number
		// and ignoring it differ nowhere else.
		Sleep: func(_ context.Context, d time.Duration) error {
			p.waits = append(p.waits, d)

			return nil
		},
	}

	return p
}

// TestThrottleIsNotAFactAboutTheDigest pins stele#209 on the verify
// engine's store. This leg reads the same forge over the same statuses
// as the assert walk, so it asks the same classifier — and it is the
// leg where the confusion costs most, because "nothing is stored for
// this digest" is its documented finding. A throttle reported through
// that sentence would say the evidence is absent when the run simply
// never got to look.
func TestThrottleIsNotAFactAboutTheDigest(t *testing.T) {
	t.Parallel()

	// The ladder's own backoff is attempt × 5s, so the pauses below are
	// the ladder's when the host named no wait, and the host's when it
	// did.
	ladder := []time.Duration{10 * time.Second, 15 * time.Second, 20 * time.Second, 25 * time.Second}

	for _, tc := range []struct {
		name    string
		respond func(http.ResponseWriter)
		// refuse is how many reads are refused before a real answer;
		// more than the budget exhausts it.
		refuse int32
		calls  int32
		waits  []time.Duration
		// found is whether the store answers at all.
		found bool
		// throttled is whether the refusal types as the host's, not the
		// digest's; forbidden whether it types as the credential's;
		// says and never are fragments it must and must not carry.
		throttled   bool
		forbidden   bool
		says, never string
	}{
		{
			name:    "a named wait is honoured over the ladder's own backoff",
			respond: retryAfter403,
			refuse:  2,
			calls:   3,
			waits:   []time.Duration{60 * time.Second, 60 * time.Second},
			found:   true,
		},
		{
			name:    "a spent budget is retried on the ladder's own backoff",
			respond: remainingZero403,
			refuse:  2,
			calls:   3,
			waits:   ladder[:2],
			found:   true,
		},
		{
			name:      "a throttle that never clears names the throttle, never the evidence",
			respond:   secondaryLimit403,
			refuse:    99,
			calls:     5,
			waits:     ladder,
			throttled: true,
			says:      "throttled this walk",
			never:     "no attestations",
		},
		{
			name:      "the whole primary-limit refusal names the throttle (stele#339)",
			respond:   primaryLimit403,
			refuse:    99,
			calls:     5,
			waits:     ladder,
			throttled: true,
			says:      "throttled this walk",
			never:     "no attestations",
		},
		{
			name:      "the whole secondary-limit refusal names the throttle (stele#339)",
			respond:   secondaryLimitWhole403,
			refuse:    99,
			calls:     5,
			waits:     ladder,
			throttled: true,
			says:      "throttled this walk",
			never:     "no attestations",
		},
		{
			name:      "a 403 on a healthy budget is the credential's (stele#339)",
			respond:   healthyBudget403,
			refuse:    99,
			calls:     1,
			forbidden: true,
			says:      "HTTP 403",
			never:     "throttled this walk",
		},
		{
			// stele#216: a bare 403 is the credential's, typed as neither
			// the host's pace nor an empty store — and it leaves the
			// propagation ladder at once, because no wait turns a refused
			// credential into a permitted one.
			name:      "a bare 403 is the credential's, refused after one attempt",
			respond:   bare403,
			refuse:    99,
			calls:     1,
			forbidden: true,
			says:      "HTTP 403",
			never:     "throttled this walk",
		},
		{
			name:      "a 401 is the same fact and the same refusal",
			respond:   unauthorized401,
			refuse:    99,
			calls:     1,
			forbidden: true,
			says:      "HTTP 401",
			never:     "no attestations",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := newThrottleProbe(t, tc.refuse, tc.respond)

			got, err := p.client.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceMayPass)

			switch {
			case tc.found && (err != nil || len(got) != 1):
				t.Fatalf("Bundles = %v, %v — a throttled read must not end the fetch", got, err)
			case !tc.found && err == nil:
				t.Fatal("Bundles answered where the forge refused")
			}

			if p.calls.Load() != tc.calls {
				t.Fatalf("calls = %d, want %d", p.calls.Load(), tc.calls)
			}

			if !slices.Equal(p.waits, tc.waits) {
				t.Fatalf("waits = %v, want %v", p.waits, tc.waits)
			}

			if tc.found {
				return
			}

			if is := errors.Is(err, gh.ErrThrottled); is != tc.throttled {
				t.Fatalf("errors.Is(%v, ErrThrottled) = %v, want %v", err, is, tc.throttled)
			}

			if is := errors.Is(err, gh.ErrForbidden); is != tc.forbidden {
				t.Fatalf("errors.Is(%v, ErrForbidden) = %v, want %v", err, is, tc.forbidden)
			}

			if !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("err = %v, want it to say %q", err, tc.says)
			}

			if strings.Contains(err.Error(), tc.never) {
				t.Fatalf("err = %v, must not say %q — that is the other refusal", err, tc.never)
			}
		})
	}
}

// provenancePage is a page holding one provenance bundle.
const provenancePage = `{"attestations": [{"bundle": {"kind": "provenance"}}]}`

// TestBundlesReadsEveryPage (stele#439): the verdict reader walks the
// store WHOLE, so a verdict that sits only on page two must reach it.
// Read one page deep, it was absent and a valid release was refused.
func TestBundlesReadsEveryPage(t *testing.T) {
	t.Parallel()

	var base string

	c, calls := client(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") == "" {
			w.Header().Set("Link", "<"+base+"/repositories/9/attestations/sha256:"+digest+
				`?per_page=100&after=cursor>; rel="next"`)
			w.Write([]byte(provenancePage)) //nolint:errcheck // test server write

			return
		}

		w.Write([]byte(`{"attestations": [{"bundle": {"kind": "verdict"}}]}`)) //nolint:errcheck // test server write
	})
	base = c.Base

	got, err := c.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceMayPass)
	if err != nil {
		t.Fatal(err)
	}

	if len(got) != 2 || string(got[1].Bundle) != `{"kind": "verdict"}` {
		t.Fatalf("Bundles = %d bundle(s), want the page-two verdict too: %+v", len(got), got)
	}

	if !strings.Contains(got[1].URI, "after=cursor") {
		t.Errorf("page-two bundle cites %s, want the page that served it", got[1].URI)
	}

	if calls.Load() != 2 {
		t.Errorf("requests = %d, want one per page", calls.Load())
	}
}

// TestBundlesReadsALinkedBundle (stele#763): the forge can answer an
// entry with an address and no bundle, and the verdict reader gets the
// bundle, citing the listing page a stranger can ask again.
func TestBundlesReadsALinkedBundle(t *testing.T) {
	t.Parallel()

	const recorded = "../gh/testdata/store-by-link"

	listing, err := os.ReadFile(recorded + "/listing.json")
	if err != nil {
		t.Fatal(err)
	}

	bodies := http.FileServer(http.Dir(recorded))
	path := "/repos/acme/widget/attestations/sha256:" + digest

	var srv *httptest.Server

	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			bodies.ServeHTTP(w, r)

			return
		}

		//nolint:errcheck // test server write
		w.Write(bytes.ReplaceAll(listing, []byte(`"bundle_url": "`), []byte(`"bundle_url": "`+srv.URL)))
	}))
	t.Cleanup(srv.Close)

	c := &ghstore.Client{Base: srv.URL, HTTP: srv.Client(), Sleep: noWait}

	got, err := c.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceMayPass)
	if err != nil || len(got) != 4 {
		t.Fatalf("Bundles = %d bundle(s), %v, want the four listed", len(got), err)
	}

	for i, b := range got {
		if b.URI != srv.URL+path+"?per_page=100" {
			t.Errorf("bundle %d cites %s, want the listing page", i+1, b.URI)
		}

		if !bytes.HasPrefix(b.Bundle, []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"`)) {
			t.Errorf("bundle %d = %.80s, want a Sigstore bundle", i+1, b.Bundle)
		}
	}
}

// A host that fails at the address is waited out by this ladder, which
// reads the listing again and asks the address the new one states.
func TestBundlesReadsTheListingAgainForAFreshLink(t *testing.T) {
	t.Parallel()

	var (
		srv    *httptest.Server
		listed atomic.Int32
		waits  []time.Duration
	)

	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/link-1":
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/link-2":
			w.Write(snappy.Encode(nil, []byte(`{"a": 1}`))) //nolint:errcheck // test server write
		default:
			//nolint:errcheck // test server write
			fmt.Fprintf(w, `{"attestations": [{"bundle": null, "bundle_url": "%s/link-%d"}]}`, srv.URL, listed.Add(1))
		}
	}))
	t.Cleanup(srv.Close)

	c := &ghstore.Client{Base: srv.URL, HTTP: srv.Client(), Sleep: func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)

		return nil
	}}

	got, err := c.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceMayPass)
	if err != nil || len(got) != 1 || string(got[0].Bundle) != `{"a": 1}` {
		t.Fatalf("Bundles = %v, %v, want the bundle at the second link", got, err)
	}

	if !slices.Equal(waits, []time.Duration{7 * time.Second}) {
		t.Errorf("waits = %v, want the one the address's host named", waits)
	}
}

// When page two fails, the whole read fails, through every rung of
// the ladder: page one alone is never returned as the store.
func TestBundlesNeverReturnsAPartialStore(t *testing.T) {
	t.Parallel()

	var base string

	c, _ := client(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") == "" {
			w.Header().Set("Link", "<"+base+"/repositories/9/attestations?after=cursor>; rel=\"next\"")
			w.Write([]byte(provenancePage)) //nolint:errcheck // test server write

			return
		}

		http.Error(w, "server prose", http.StatusInternalServerError)
	})
	base = c.Base
	c.Attempts = 2

	got, err := c.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceMayPass)
	if err == nil || !strings.Contains(err.Error(), "after 2 attempt(s)") || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("Bundles = %v, want the failed page through the ladder", err)
	}

	if got != nil {
		t.Errorf("a failed read returned %d bundle(s)", len(got))
	}
}

// noWait is a retry clock that takes no wall time.
func noWait(context.Context, time.Duration) error { return nil }
