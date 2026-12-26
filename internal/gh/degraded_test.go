// The seam exists so a degraded read is TYPED: a 404, a 403, a
// malformed body and a dead socket are four different facts, and an
// engine that cannot tell them apart manufactures the impression of
// coverage out of an outage. So these tables walk the WHOLE read
// surface rather than one representative read — a refusal only some
// reads make is exactly the shape that ships a green walk over an
// unreadable forge.

package gh_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/monumental-archive/stele/internal/gh"
)

// read is one named read on the client, reduced to whether it
// answered and how it failed, so one table can state each read's
// documented stance on an absence.
type read struct {
	name string
	call func(context.Context, *gh.Client) (bool, error)
	// absentIsAnswer records the reads whose 404 is a fact about the
	// subject ("no such file", "no attestations") rather than a
	// missing population source.
	absentIsAnswer bool
	// decodes records the reads that parse the body; the two that do
	// not carry opaque bytes through by design.
	decodes bool
	// asks is the first address the read requests, and accepts the
	// answer it says it can take.
	asks, accepts string
}

// The accept types the reads name: an asset download names none.
const (
	acceptJSON = "application/vnd.github+json"
	acceptRaw  = "application/vnd.github.raw+json"
)

// garbage is a body no read can parse.
const garbage = "not json"

// everyRead is the client's whole read surface over release facts, once
// each.
func everyRead() []read {
	const (
		repo    = "/repos/acme/widget"
		perPage = "?per_page=100"
	)

	return []read{
		{
			name: "ListRepos", decodes: true, asks: "/orgs/acme/repos" + perPage, accepts: acceptJSON,
			call: func(ctx context.Context, c *gh.Client) (bool, error) {
				out, err := c.ListRepos(ctx, "acme")

				return len(out) > 0, err
			},
		},
		{
			name: "ReleaseTags", decodes: true, asks: repo + "/releases" + perPage, accepts: acceptJSON,
			call: func(ctx context.Context, c *gh.Client) (bool, error) {
				out, err := c.ReleaseTags(ctx, "acme", "widget")

				return len(out) > 0, err
			},
		},
		{
			name: "ReleaseAssets", decodes: true, asks: repo + "/releases/tags/v1.0.0", accepts: acceptJSON,
			call: func(ctx context.Context, c *gh.Client) (bool, error) {
				out, err := c.ReleaseAssets(ctx, "acme", "widget", "v1.0.0")

				return len(out) > 0, err
			},
		},
		{
			name: "ReleaseDate", decodes: true, asks: repo + "/releases/tags/v1.0.0", accepts: acceptJSON,
			call: func(ctx context.Context, c *gh.Client) (bool, error) {
				out, err := c.ReleaseDate(ctx, "acme", "widget", "v1.0.0")

				return !out.IsZero(), err
			},
		},
		{
			name: "ReleaseByTag", absentIsAnswer: true, decodes: true,
			asks: repo + "/releases/tags/v1.0.0", accepts: acceptJSON,
			call: func(ctx context.Context, c *gh.Client) (bool, error) {
				out, ok, err := c.ReleaseByTag(ctx, "acme", "widget", "v1.0.0")

				return ok || out != nil, err
			},
		},
		{
			name: "Asset", asks: "/acme/widget/releases/download/v1.0.0/app.bin",
			call: func(ctx context.Context, c *gh.Client) (bool, error) {
				out, err := c.Asset(ctx, "acme", "widget", "v1.0.0", "app.bin")

				return len(out) > 0, err
			},
		},
		{
			name: "AssetHead", asks: "/acme/widget/releases/download/v1.0.0/app.bin",
			call: func(ctx context.Context, c *gh.Client) (bool, error) {
				out, err := c.AssetHead(ctx, "acme", "widget", "v1.0.0", "app.bin", 4)

				return len(out) > 0, err
			},
		},
		{
			name: "AssetSHA256", asks: "/acme/widget/releases/download/v1.0.0/app.bin",
			call: func(ctx context.Context, c *gh.Client) (bool, error) {
				out, err := c.AssetSHA256(ctx, "acme", "widget", "v1.0.0", gh.ReleaseAsset{
					Name: "app.bin", Size: int64(len(garbage)),
				})

				return out != "", err
			},
		},
		{
			name: "FileAt", absentIsAnswer: true, asks: repo + "/contents/ci.yml?ref=v1.0.0", accepts: acceptRaw,
			call: func(ctx context.Context, c *gh.Client) (bool, error) {
				out, ok, err := c.FileAt(ctx, "acme", "widget", "ci.yml", "v1.0.0")

				return ok || len(out) > 0, err
			},
		},
		{
			name: "CommitSHA", absentIsAnswer: true, decodes: true, asks: repo + "/commits/v1.0.0", accepts: acceptJSON,
			call: func(ctx context.Context, c *gh.Client) (bool, error) {
				out, ok, err := c.CommitSHA(ctx, "acme", "widget", "v1.0.0")

				return ok || out != "", err
			},
		},
		{
			name: "Attestations", absentIsAnswer: true, decodes: true,
			asks: repo + "/attestations/sha256:" + testHex + perPage, accepts: acceptJSON,
			call: func(ctx context.Context, c *gh.Client) (bool, error) {
				out, err := c.Attestations(ctx, "acme", "widget", testHex)

				return len(out) > 0, err
			},
		},
		// The owner's store is named by the owner's kind, read first: a
		// 404 there is an owner that does not exist, never an answer.
		{
			name: "OwnerAttestations", decodes: true, asks: "/users/acme", accepts: acceptJSON,
			call: func(ctx context.Context, c *gh.Client) (bool, error) {
				out, err := c.Attestations(ctx, "acme", "", testHex)

				return len(out) > 0, err
			},
		},
		{
			name: "DependencyGraphSBOM", decodes: true, asks: repo + "/dependency-graph/sbom", accepts: acceptJSON,
			call: func(ctx context.Context, c *gh.Client) (bool, error) {
				out, err := c.DependencyGraphSBOM(ctx, "acme", "widget")

				return len(out) > 0, err
			},
		},
		{
			name: "PackageVersionDigest", decodes: true,
			asks: "/orgs/acme/packages/container/widget/versions" + perPage, accepts: acceptJSON,
			call: func(ctx context.Context, c *gh.Client) (bool, error) {
				out, err := c.PackageVersionDigest(ctx, "acme", "widget", "latest")

				return out != "", err
			},
		},
		{
			name: "Workflows", absentIsAnswer: true, decodes: true,
			asks: repo + "/contents/.github/workflows", accepts: acceptJSON,
			call: func(ctx context.Context, c *gh.Client) (bool, error) {
				out, err := c.Workflows(ctx, "acme", "widget")

				return len(out) > 0, err
			},
		},
		{
			name: "FailedRuns", absentIsAnswer: true, decodes: true,
			asks: repo + "/actions/runs?branch=v1.0.0&per_page=100", accepts: acceptJSON,
			call: func(ctx context.Context, c *gh.Client) (bool, error) {
				out, err := c.FailedRuns(ctx, "acme", "widget", "v1.0.0")

				return len(out) > 0, err
			},
		},
	}
}

// onlyAsked makes one read against a server that has nothing, and
// returns the request it was sent. A 404 is no read's to retry, so one
// request is all of it.
func onlyAsked(t *testing.T, r read, token string) *http.Request {
	t.Helper()

	var (
		mu    sync.Mutex
		asked []*http.Request
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		asked = append(asked, req)

		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)

	c := &gh.Client{Base: srv.URL, Download: srv.URL, Token: token, HTTP: srv.Client(), Sleep: noWait}

	if _, err := r.call(t.Context(), c); err != nil && r.absentIsAnswer {
		t.Fatalf("%s = %v", r.name, err)
	}

	mu.Lock()
	defer mu.Unlock()

	if len(asked) != 1 {
		t.Fatalf("%s sent %d requests, want one", r.name, len(asked))
	}

	return asked[0]
}

// TestEveryReadAsksInFull: the address each read asks, the answer
// it says it can take, the API version it was written against, and the
// credential, sent when the client holds one and not otherwise.
func TestEveryReadAsksInFull(t *testing.T) {
	t.Parallel()

	for _, r := range everyRead() {
		for token, authorization := range map[string]string{"": "", "test-token": "Bearer test-token"} {
			t.Run(r.name+" with the token "+strconv.Quote(token), func(t *testing.T) {
				t.Parallel()

				req := onlyAsked(t, r, token)

				if got := req.URL.RequestURI(); got != r.asks {
					t.Errorf("asked %s, want %s", got, r.asks)
				}

				version := "2022-11-28"
				if r.accepts == "" {
					version = "" // the download host is not the API
				}

				for name, want := range map[string]string{
					"Accept": r.accepts, "X-Github-Api-Version": version, "Authorization": authorization,
				} {
					if got := strings.Join(req.Header.Values(name), ", "); got != want {
						t.Errorf("%s = %q, want %q", name, got, want)
					}
				}
			})
		}
	}
}

// everyPath answers every request with one scripted status and body.
// It sends no Link header, so a listing is one page — the fault under
// test is that page's, never the page bound.
func everyPath(t *testing.T, status int, body string) *gh.Client {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		writeBody(w, []byte(body))
	}))
	t.Cleanup(srv.Close)

	c := gh.New("")
	ownTransport(c, srv)
	c.Base = srv.URL
	c.Download = srv.URL
	c.Sleep = noWait

	return c
}

// TestEveryReadRefusesAnUnreadableForge: a credential that cannot
// read must refuse from EVERY read. The reads whose absence is an
// answer are the dangerous ones here — a 403 swallowed as "nothing
// recorded" is a clean verdict over evidence nobody looked at.
func TestEveryReadRefusesAnUnreadableForge(t *testing.T) {
	t.Parallel()

	c := everyPath(t, http.StatusForbidden, "")

	for _, r := range everyRead() {
		t.Run(r.name, func(t *testing.T) {
			t.Parallel()

			answered, err := r.call(t.Context(), c)
			if answered || err == nil {
				t.Fatalf("%s = %v, %v over a forbidden forge — unreadable is not empty", r.name, answered, err)
			}

			// The download host is not the API, and its 403 is not typed.
			if r.accepts != "" && !errors.Is(err, gh.ErrForbidden) {
				t.Fatalf("%s = %v, want ErrForbidden", r.name, err)
			}
		})
	}
}

// TestAbsenceIsAnswerOrRefusal pins the other half by name: a 404 is
// a FACT for the reads that document it (no such file, no
// attestations, no notes ref) and a missing population source for the
// rest. Both halves in one table, because the whole point is that the
// two are told apart.
func TestAbsenceIsAnswerOrRefusal(t *testing.T) {
	t.Parallel()

	c := everyPath(t, http.StatusNotFound, "")

	for _, r := range everyRead() {
		t.Run(r.name, func(t *testing.T) {
			t.Parallel()

			answered, err := r.call(t.Context(), c)

			if !r.absentIsAnswer {
				if answered || err == nil {
					t.Fatalf("%s = %v, %v over a missing population source", r.name, answered, err)
				}

				return
			}

			if err != nil {
				t.Fatalf("%s = %v, want the recorded absence as an answer", r.name, err)
			}

			if answered {
				t.Fatalf("%s answered from a 404 — an absence carries nothing", r.name)
			}
		})
	}
}

// TestDecodingReadsRefuseGarbage: a body that parses as nothing is a
// fault, never an empty answer. The reads that do not decode carry the
// bytes through — an asset is opaque, whether all of it is read, its
// opening or its digest, and a file read falls
// back to raw bytes when the JSON envelope is absent, which is the
// documented behaviour behind a proxy that strips the accept header.
func TestDecodingReadsRefuseGarbage(t *testing.T) {
	t.Parallel()

	c := everyPath(t, http.StatusOK, garbage)

	for _, r := range everyRead() {
		t.Run(r.name, func(t *testing.T) {
			t.Parallel()

			answered, err := r.call(t.Context(), c)

			if r.decodes {
				if answered || err == nil {
					t.Fatalf("%s = %v, %v over an unparsable body", r.name, answered, err)
				}

				return
			}

			if err != nil || !answered {
				t.Fatalf("%s = %v, %v — opaque bytes pass through", r.name, answered, err)
			}
		})
	}
}

// TestStatusClasses pins the three ways one status is read: 401 is
// the same unreadable sentinel as 403, a 4xx that is neither is a
// plain refusal naming only the status, and the server's prose never
// travels with it.
func TestStatusClasses(t *testing.T) {
	t.Parallel()

	t.Run("401 is the unreadable sentinel", func(t *testing.T) {
		t.Parallel()

		_, err := everyPath(t, http.StatusUnauthorized, "").ListRepos(t.Context(), "acme")
		if !errors.Is(err, gh.ErrForbidden) {
			t.Fatalf("401 = %v, want ErrForbidden", err)
		}
	})

	t.Run("an unclassified 4xx names the status alone", func(t *testing.T) {
		t.Parallel()

		_, err := everyPath(t, http.StatusBadRequest, "server-controlled prose").ListRepos(t.Context(), "acme")
		if err == nil || !strings.Contains(err.Error(), "HTTP 400") {
			t.Fatalf("400 = %v, want the status", err)
		}

		if strings.Contains(err.Error(), "prose") {
			t.Fatal("the server-controlled body leaked into the error")
		}
	})
}

// TestTransportFaults covers the three ways a read fails before any
// status exists — the URL never becomes a request, the connection
// never happens, the body never finishes — on both hosts, because the
// API and the download host are separate addresses with separate
// failure modes.
func TestTransportFaults(t *testing.T) {
	t.Parallel()

	// DEL is a control character net/url refuses, so the request never
	// exists to be sent.
	const unbuildable = "http://example\x7f.invalid"

	t.Run("an unbuildable API URL", func(t *testing.T) {
		t.Parallel()

		c := gh.New("")
		ownTransport(c, nil)
		c.Base = unbuildable
		c.Sleep = noWait

		if _, err := c.ListRepos(t.Context(), "acme"); err == nil || !strings.Contains(err.Error(), "build request") {
			t.Fatalf("Repos = %v, want the build-request refusal", err)
		}
	})

	t.Run("an unbuildable download URL", func(t *testing.T) {
		t.Parallel()

		c := gh.New("")
		ownTransport(c, nil)
		c.Download = unbuildable
		c.Sleep = noWait

		if _, err := c.Asset(t.Context(), "acme", "widget", "v1.0.0", "app.bin"); err == nil ||
			!strings.Contains(err.Error(), "build request") {
			t.Fatalf("Asset = %v, want the build-request refusal", err)
		}
	})

	t.Run("a dead host", func(t *testing.T) {
		t.Parallel()

		c := everyPath(t, http.StatusOK, "")
		dead := deadServer(t)
		c.Base, c.Download = dead, dead

		if _, err := c.ListRepos(t.Context(), "acme"); err == nil {
			t.Error("Repos over a dead API host did not refuse")
		}

		if _, err := c.Asset(t.Context(), "acme", "widget", "v1.0.0", "app.bin"); err == nil {
			t.Error("Asset over a dead download host did not refuse")
		}
	})

	t.Run("a truncated body", func(t *testing.T) {
		t.Parallel()

		c := truncatingServer(t)

		if _, err := c.ListRepos(t.Context(), "acme"); err == nil || !strings.Contains(err.Error(), "read") {
			t.Errorf("Repos = %v, want the read refusal", err)
		}

		if _, err := c.Asset(t.Context(), "acme", "widget", "v1.0.0", "app.bin"); err == nil ||
			!strings.Contains(err.Error(), "read") {
			t.Errorf("Asset = %v, want the read refusal", err)
		}
	})
}

// deadServer returns the address of a server that has stopped
// listening, so a dial fails rather than a status arriving.
func deadServer(t *testing.T) string {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close()

	return srv.URL
}

// truncatingServer promises more bytes than it delivers on every
// path, so the read fails mid-body.
func truncatingServer(t *testing.T) *gh.Client {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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
		conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n[{\"name\":"))
	}))
	t.Cleanup(srv.Close)

	c := gh.New("")
	ownTransport(c, srv)
	c.Base = srv.URL
	c.Download = srv.URL
	c.Sleep = noWait

	return c
}

// TestPaginationBound pins the walk's other end: a listing whose Link
// header names a next page forever is a broken host, and the read must
// end with a named refusal rather than paging forever. Here every
// answer links back to itself — the circle the bound exists for.
func TestPaginationBound(t *testing.T) {
	t.Parallel()

	page := []byte(`[{"name": "widget", "archived": false, "fork": false}]`)

	srv := httptest.NewServer(upTo(walkEnd, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "<http://"+r.Host+r.URL.RequestURI()+`>; rel="next"`)
		writeBody(w, page)
	}))
	t.Cleanup(srv.Close)

	c := gh.New("")
	ownTransport(c, srv)
	c.Base = srv.URL
	c.Sleep = noWait

	if _, err := c.ListRepos(t.Context(), "acme"); err == nil || !strings.Contains(err.Error(), "did not converge") {
		t.Fatalf("Repos = %v, want the pagination bound", err)
	}
}

// TestAssetRetryExhausted pins the download ladder's end: a host that
// only ever answers 429 ends the read with a named refusal after the
// attempt budget, not with empty bytes.
func TestAssetRetryExhausted(t *testing.T) {
	t.Parallel()

	forge := flakyServer(t, http.StatusTooManyRequests, 99)

	if _, err := forge.client.Asset(t.Context(), "acme", "widget", "v1.0.0", "app.bin"); err == nil ||
		!strings.Contains(err.Error(), "after 4 attempts") {
		t.Fatalf("Asset = %v, want the bounded refusal", err)
	}

	if forge.seen != 4 {
		t.Fatalf("attempts = %d, want the 4-attempt bound", forge.seen)
	}
}

// crookedServer scripts one half-answered read per path: the map IS
// the script, and anything absent from it answers 404 — which is
// itself one of the faults under test. Each entry breaks exactly one
// link of a two-step read, which is where a seam that reads "the
// first hop worked, so the answer is good" goes wrong.
func crookedServer(t *testing.T) *gh.Client {
	t.Helper()

	bodies := map[string]string{
		// A contents envelope that declares base64 and is not.
		"/repos/acme/widget/contents/badb64.yml": `{"content": "!! not base64 !!", "encoding": "base64"}`,

		// A workflow directory listing whose one file cannot be read.
		"/repos/acme/widget/contents/.github/workflows": `[{"name": "locked.yml", "type": "file"}]`,
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/acme/widget/contents/.github/workflows/locked.yml" {
			w.WriteHeader(http.StatusForbidden)

			return
		}

		body, ok := bodies[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)

			return
		}

		writeBody(w, []byte(body))
	}))
	t.Cleanup(srv.Close)

	c := gh.New("")
	ownTransport(c, srv)
	c.Base = srv.URL
	c.Sleep = noWait

	return c
}

// TestHalfAnsweredReads: every read here resolves in two hops, and a
// first hop that succeeded says nothing about the second. Each row
// names the hop that broke.
func TestHalfAnsweredReads(t *testing.T) {
	t.Parallel()

	c := crookedServer(t)

	t.Run("an envelope that declares base64 and is not", func(t *testing.T) {
		t.Parallel()

		content, found, err := c.FileAt(t.Context(), "acme", "widget", "badb64.yml", "v1")
		if err == nil || !strings.HasPrefix(err.Error(), "gh: contents of acme/widget:badb64.yml: gh: base64: ") {
			t.Fatalf("FileAt = %v, want the base64 refusal", err)
		}

		if found || content != nil {
			t.Fatalf("FileAt = %q, %v beside a refusal", content, found)
		}
	})

	t.Run("a listed workflow the credential cannot read", func(t *testing.T) {
		t.Parallel()

		out, err := c.Workflows(t.Context(), "acme", "widget")
		if !errors.Is(err, gh.ErrForbidden) {
			t.Fatalf("Workflows = %v, %v — an unreadable member is not a shorter list", out, err)
		}
	})
}
