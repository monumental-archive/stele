// An interrupt ends every retry ladder in its wait (stele#592). They
// are held here together because each waits through this package's
// Sleep.

package gh_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/ctlog"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/ghstore"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/published"
	"github.com/monumental-archive/stele/internal/verify"
)

// interruptBound is how long an interrupted read may still take: far
// longer than one that heeds its context needs, and shorter than any
// ladder's whole wait.
const interruptBound = 5 * time.Second

// endsWith is what read ended with. One that has not ended soon after
// ctx did fails the test, which does not wait for it.
func endsWith(ctx context.Context, t *testing.T, read func() error) error {
	t.Helper()

	ended := make(chan error, 1)

	go func() { ended <- read() }()

	select {
	case err := <-ended:
		return err
	case <-ctx.Done():
	}

	select {
	case err := <-ended:
		return err
	case <-time.After(interruptBound):
		t.Fatalf("the read had not ended %v after its context", interruptBound)

		return nil
	}
}

func TestInterruptEndsEveryRetryLadder(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name   string
		status int
		read   func(ctx context.Context, srv *httptest.Server) error
	}{
		{
			name: "the forge's API", status: http.StatusBadGateway,
			read: func(ctx context.Context, srv *httptest.Server) error {
				_, err := (&gh.Client{Base: srv.URL, HTTP: srv.Client()}).ReleaseTags(ctx, "acme", "widget")

				return err
			},
		},
		{
			name: "a release asset", status: http.StatusBadGateway,
			read: func(ctx context.Context, srv *httptest.Server) error {
				_, err := (&gh.Client{Download: srv.URL, HTTP: srv.Client()}).Asset(ctx, "acme", "widget", "v1", "a")

				return err
			},
		},
		{
			name: "the attestation store", status: http.StatusNotFound,
			read: func(ctx context.Context, srv *httptest.Server) error {
				c := ghstore.New("")
				c.Base, c.HTTP = srv.URL, srv.Client()

				_, err := c.Bundles(ctx, "acme/widget", "00", verify.AbsenceMayPass)

				return err
			},
		},
		{
			name: "a published file not served yet", status: http.StatusNotFound,
			read: func(ctx context.Context, srv *httptest.Server) error {
				_, err := published.New("t").Fetch(ctx, "a", srv.URL)

				return err
			},
		},
		{
			name: "a published file its host fails on", status: http.StatusBadGateway,
			read: func(ctx context.Context, srv *httptest.Server) error {
				_, err := published.New("t").Fetch(ctx, "a", srv.URL)

				return err
			},
		},
		{
			name: "a git fetch", status: http.StatusBadGateway,
			read: func(ctx context.Context, srv *httptest.Server) error {
				_, err := (&gitfetch.Fetcher{}).Fetch(ctx, srv.URL+"/acme/widget.git", "", gitfetch.Want{Tags: true})

				return err
			},
		},
		{
			name: "a transparency log", status: http.StatusBadGateway,
			read: func(ctx context.Context, srv *httptest.Server) error {
				c := &ctlog.Client{
					URL: srv.URL, HTTP: srv.Client(), Clock: ctlog.WallClock{}, Deadline: time.Now().Add(time.Hour),
				}

				_, err := c.TreeHead(ctx)

				return err
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// The interrupt is the host's; the timeout is for a read that
			// neither asks the host nor ends.
			ctx, cancel := context.WithTimeout(t.Context(), 2*interruptBound)
			defer cancel()

			var asked atomic.Int32

			// Every ladder's first wait is seconds long, so an interrupt
			// this soon after the answer lands in it.
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				asked.Add(1)
				time.AfterFunc(500*time.Millisecond, cancel)
				w.WriteHeader(tt.status)
			}))
			t.Cleanup(srv.Close)

			err := endsWith(ctx, t, func() error { return tt.read(ctx, srv) })
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("the read ended with %v, want the context's error", err)
			}

			if n := asked.Load(); n != 1 {
				t.Fatalf("the host was asked %d times, want once", n)
			}
		})
	}
}

// TestInterruptEndsARequest: a request the host never answers ends with
// the context, and is not tried again.
func TestInterruptEndsARequest(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		read func(ctx context.Context, srv *httptest.Server) error
	}{
		{"the forge's API", func(ctx context.Context, srv *httptest.Server) error {
			_, err := (&gh.Client{Base: srv.URL, HTTP: srv.Client()}).ReleaseTags(ctx, "acme", "widget")

			return err
		}},
		{"a release asset", func(ctx context.Context, srv *httptest.Server) error {
			_, err := (&gh.Client{Download: srv.URL, HTTP: srv.Client()}).Asset(ctx, "acme", "widget", "v1", "a")

			return err
		}},
		{"a published file", func(ctx context.Context, srv *httptest.Server) error {
			f := published.New("t")
			f.Log = func(string, ...any) { t.Error("an interrupted request was logged as one to retry") }

			_, err := f.Fetch(ctx, "a", srv.URL)

			return err
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())

			// A client that never hangs up is answered in the end, so its
			// read ends with something else than the interrupt, and the
			// server, which waits for its open requests, can close.
			srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				cancel()

				select {
				case <-r.Context().Done():
				case <-time.After(interruptBound):
				}
			}))
			t.Cleanup(srv.Close)

			if err := tt.read(ctx, srv); !errors.Is(err, context.Canceled) {
				t.Fatalf("the read ended with %v, want the context's error", err)
			}
		})
	}
}
