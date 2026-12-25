// What a caller outside the package cannot see of a refused read: the
// value each inner step hands back beside its error. A step that said
// "found", or carried a page, beside a refusal would be safe only while
// every caller asks about the error first.

package gh

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// statusServer answers every request with one status, the headers given
// and one body.
func statusServer(t *testing.T, status int, header map[string]string, body string) *Client {
	t.Helper()

	var asked atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Past any ladder's end, a status none runs again: a ladder that
		// lost its end fails its test rather than holding the run open.
		if asked.Add(1) > 2*transientAttempts {
			w.WriteHeader(http.StatusTeapot)

			return
		}

		for k, v := range header {
			w.Header().Set(k, v)
		}

		w.WriteHeader(status)

		if _, err := w.Write([]byte(body)); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)

	return &Client{
		Base: srv.URL, HTTP: srv.Client(),
		Sleep: noWait,
	}
}

// noWait is the clock of a test that is not about the wait.
func noWait(context.Context, time.Duration) error { return nil }

// mustRefuse holds one refused step: nothing found, nothing carried,
// and a refusal that opens as wanted.
func mustRefuse(t *testing.T, answer page, found bool, err error, want string) {
	t.Helper()

	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("err = %v, want a refusal opening %q", err, want)
	}

	if found || answer.body != nil || answer.next != "" {
		t.Errorf("a refused read answered %q, %q, %v", answer.body, answer.next, found)
	}
}

// TestOnceCarriesNothingBesideARefusal: one request, every way it can
// end in no answer.
func TestOnceCarriesNothingBesideARefusal(t *testing.T) {
	t.Parallel()

	const what = "gh: /x: HTTP "

	for _, tc := range []struct {
		name   string
		status int
		header map[string]string
		want   string
		// is the sentinel the refusal wraps; none for a plain one.
		is error
	}{
		{name: "unauthorized", status: http.StatusUnauthorized, want: what + "401: ", is: ErrForbidden},
		{name: "forbidden", status: http.StatusForbidden, want: what + "403: ", is: ErrForbidden},
		{
			name: "throttled", status: http.StatusForbidden, header: map[string]string{"Retry-After": "1"},
			want: what + "403: ", is: ErrThrottled,
		},
		{name: "too many requests", status: http.StatusTooManyRequests, want: what + "429: ", is: errTransient},
		{name: "a failing host", status: http.StatusInternalServerError, want: what + "500: ", is: errTransient},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c := statusServer(t, tc.status, tc.header, "prose")

			answer, found, err := c.once(t.Context(), c.Base+"/x", "/x", ghJSON)
			mustRefuse(t, answer, found, err, tc.want)

			if !errors.Is(err, tc.is) {
				t.Errorf("err = %v, want it to wrap %v", err, tc.is)
			}
		})
	}

	t.Run("a status with no class of its own", func(t *testing.T) {
		t.Parallel()

		c := statusServer(t, http.StatusBadRequest, nil, "prose")

		answer, found, err := c.once(t.Context(), c.Base+"/x", "/x", ghJSON)
		mustRefuse(t, answer, found, err, what+"400")

		if Retryable(err) {
			t.Errorf("err = %v, which the ladder would run again", err)
		}
	})

	t.Run("a request that cannot be built", func(t *testing.T) {
		t.Parallel()

		answer, found, err := (&Client{}).once(t.Context(), "http://example\x7f.invalid", "/x", ghJSON)
		mustRefuse(t, answer, found, err, "gh: build request: ")
	})

	t.Run("a host that is not there", func(t *testing.T) {
		t.Parallel()

		c := &Client{HTTP: &http.Client{Transport: &http.Transport{}}}

		answer, found, err := c.once(t.Context(), "http://127.0.0.1:1/x", "/x", ghJSON)
		mustRefuse(t, answer, found, err, "gh: /x: ")
	})

	t.Run("a body cut short", func(t *testing.T) {
		t.Parallel()

		// More is promised than is written, so the read ends mid-body.
		c := statusServer(t, http.StatusOK, map[string]string{"Content-Length": "4096"}, "[")

		answer, found, err := c.once(t.Context(), c.Base+"/x", "/x", ghJSON)
		mustRefuse(t, answer, found, err, "gh: /x: read: ")
	})
}

// TestFetchCarriesNothingBesideARefusal: the ladder's own two ends, the
// budget spent and the wait interrupted.
func TestFetchCarriesNothingBesideARefusal(t *testing.T) {
	t.Parallel()

	t.Run("the budget is spent", func(t *testing.T) {
		t.Parallel()

		c := statusServer(t, http.StatusBadGateway, nil, "")

		answer, found, err := c.fetch(t.Context(), c.Base+"/x", "/x", ghJSON)
		mustRefuse(t, answer, found, err, "gh: /x: after 4 attempts: ")
	})

	t.Run("the wait is interrupted", func(t *testing.T) {
		t.Parallel()

		interrupted := errors.New("interrupted")

		c := statusServer(t, http.StatusBadGateway, nil, "")
		c.Sleep = func(context.Context, time.Duration) error { return interrupted }

		answer, found, err := c.fetch(t.Context(), c.Base+"/x", "/x", ghJSON)
		mustRefuse(t, answer, found, err, "gh: /x: interrupted")

		if !errors.Is(err, interrupted) {
			t.Errorf("err = %v, want the clock's own", err)
		}
	})
}

// TestReleaseAtCarriesNothingBesideARefusal: neither a refused read nor
// an unreadable release is one the forge has.
func TestReleaseAtCarriesNothingBesideARefusal(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		status int
		want   string
	}{
		{"a refused read", http.StatusForbidden, "gh: /repos/acme/widget/releases/tags/v1.0.0: HTTP 403: "},
		{"a body that is no release", http.StatusOK, "gh: release acme/widget@v1.0.0: jsonx: decode: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rel, found, err := statusServer(t, tc.status, nil, "[]").releaseAt(t.Context(), "acme", "widget", "v1.0.0")
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Errorf("err = %v, want a refusal opening %q", err, tc.want)
			}

			if found || rel != nil {
				t.Errorf("releaseAt = %v, %v beside a refusal", rel, found)
			}
		})
	}
}

// TestOwnerStoreNamesNoPathBesideARefusal: an owner whose store cannot
// be named yields no path to read.
func TestOwnerStoreNamesNoPathBesideARefusal(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"a refused read", http.StatusForbidden, "", "gh: /users/acme: HTTP 403: "},
		{"no such owner", http.StatusNotFound, "", `gh: owner "acme" does not exist`},
		{"a body that is no account", http.StatusOK, "[]", "gh: owner acme: jsonx: decode: "},
		{"no account type", http.StatusOK, "{}", `gh: owner "acme": the forge states no account type`},
		{
			"a kind that sorts before the two", http.StatusOK, `{"type": "Bot"}`,
			`gh: owner "acme" is a Bot account, which keeps no attestation store`,
		},
		{
			"a kind that sorts after the two", http.StatusOK, `{"type": "Visitor"}`,
			`gh: owner "acme" is a Visitor account, which keeps no attestation store`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			path, err := statusServer(t, tc.status, nil, tc.body).ownerStore(t.Context(), "acme")
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Errorf("err = %v, want a refusal opening %q", err, tc.want)
			}

			if path != "" {
				t.Errorf("the refusal came with the path %q", path)
			}
		})
	}
}

// TestSameOrigin: a link shares the API's origin only when both parse
// and scheme and host are both the same, whichever way they differ.
func TestSameOrigin(t *testing.T) {
	t.Parallel()

	const unparsable = "https://api\x7f.example"

	for _, tc := range []struct {
		name, link, base string
		want             bool
	}{
		{"the same scheme and host", "https://api.example/x?page=2", "https://api.example", true},
		{"a host that sorts before", "https://aaa.example/x", "https://api.example", false},
		{"a host that sorts after", "https://zzz.example/x", "https://api.example", false},
		{"a scheme that sorts before", "http://api.example/x", "https://api.example", false},
		{"a scheme that sorts after", "https://api.example/x", "http://api.example", false},
		{"a link that does not parse", unparsable, "https://api.example", false},
		{"a base that does not parse", "https://api.example/x", unparsable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := sameOrigin(tc.link, tc.base); got != tc.want {
				t.Errorf("sameOrigin(%q, %q) = %v, want %v", tc.link, tc.base, got, tc.want)
			}
		})
	}
}

// TestSleepEndsWithItsContext: an interrupt ends the wait at once, and
// says why the context ended.
func TestSleepEndsWithItsContext(t *testing.T) {
	t.Parallel()

	why := errors.New("the run was told to stop")

	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(why)

	err := Sleep(ctx, 5*time.Second)
	if !errors.Is(err, why) || err.Error() != "interrupted while waiting: "+why.Error() {
		t.Fatalf("Sleep = %v, want the context's own cause", err)
	}
}
