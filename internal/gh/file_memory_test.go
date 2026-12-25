// The client's memory of files at commits (stele#609): a file at a full
// commit id cannot change, so it is asked of the forge once, and a file
// at any ref that can move is asked every time.

package gh_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/monumental-archive/stele/internal/gh"
)

// The commits the tests read at, in git's two object formats, and what
// contentsForge serves for a file at the first.
const (
	firstCommit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	shortCommit = "aaaaaaaaaaaa"
	longCommit  = testHex

	contents  = "/repos/acme/canon/contents/"
	heldBytes = contents + "held@" + firstCommit
)

// contentsForge serves every file as its own path at the ref asked,
// answers 404 for a file named "absent" and 503 for one named "torn",
// and counts the requests that reach it. The client is a literal: its
// memory needs no constructor.
func contentsForge(t *testing.T) (*gh.Client, *atomic.Int32) {
	t.Helper()

	asked := &atomic.Int32{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := asked.Add(1)

		switch {
		case n > ladderEnd, strings.HasSuffix(r.URL.Path, "/absent"):
			w.WriteHeader(http.StatusNotFound)
		case strings.HasSuffix(r.URL.Path, "/torn"):
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			writeBody(w, []byte(r.URL.Path+"@"+r.URL.Query().Get("ref")))
		}
	}))
	t.Cleanup(srv.Close)

	return &gh.Client{Base: srv.URL, HTTP: srv.Client(), Sleep: noWait}, asked
}

// TestClientRemembersAFileAtACommit: a file at a full commit id is read
// once, whatever the answer, and a file at any other ref every time.
func TestClientRemembersAFileAtACommit(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, path, ref string
		content         string
		found           bool
		refusal         string
		// asked is the requests two readings cost.
		asked int32
	}{
		{
			name: "a file at a commit", path: "held", ref: firstCommit,
			content: heldBytes, found: true, asked: 1,
		},
		{
			name: "a commit in the longer object format", path: "held", ref: longCommit,
			content: contents + "held@" + longCommit, found: true, asked: 1,
		},
		{name: "a file absent at the commit", path: "absent", ref: firstCommit, asked: 1},
		{
			name: "a read refused on every attempt", path: "torn", ref: firstCommit,
			refusal: "gh: " + contents + "torn?ref=" + firstCommit + ": after 4 attempts: " +
				"gh: " + contents + "torn?ref=" + firstCommit + ": HTTP 503: gh: transient",
			asked: 4,
		},
		{
			name: "a tag", path: "held", ref: "v1.0.0",
			content: contents + "held@v1.0.0", found: true, asked: 2,
		},
		{
			name: "an abbreviated commit", path: "held", ref: shortCommit,
			content: contents + "held@" + shortCommit, found: true, asked: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c, asked := contentsForge(t)

			for range 2 {
				content, found, err := c.FileAt(t.Context(), "acme", "canon", tc.path, tc.ref)

				var refusal string
				if err != nil {
					refusal = err.Error()
				}

				if string(content) != tc.content || found != tc.found || refusal != tc.refusal {
					t.Errorf("FileAt = %q, %v, %q, want %q, %v, %q both times",
						content, found, refusal, tc.content, tc.found, tc.refusal)
				}
			}

			if got := asked.Load(); got != tc.asked {
				t.Errorf("the forge was asked %d times, want %d", got, tc.asked)
			}
		})
	}

	t.Run("a caller overwrites the bytes it was given", func(t *testing.T) {
		t.Parallel()

		c, _ := contentsForge(t)

		// The second reader is given a remembered answer, and so is the
		// third: neither may see what the one before it wrote.
		for range 3 {
			content, _, err := c.FileAt(t.Context(), "acme", "canon", "held", firstCommit)
			if err != nil || string(content) != heldBytes {
				t.Fatalf("FileAt = %q, %v, want the file's own bytes %q", content, err, heldBytes)
			}

			clear(content)
		}
	})
}

// TestClientAsksForEachFileAtACommit: the owner, the repository, the
// path and the commit are each part of the question, so no file is
// answered with another's bytes.
func TestClientAsksForEachFileAtACommit(t *testing.T) {
	t.Parallel()

	c, _ := contentsForge(t)

	for _, q := range [][4]string{
		{"acme", "canon", "held", firstCommit},
		{"other", "canon", "held", firstCommit},
		{"acme", "other", "held", firstCommit},
		{"acme", "canon", "other", firstCommit},
		{"acme", "canon", "held", longCommit},
	} {
		content, _, err := c.FileAt(t.Context(), q[0], q[1], q[2], q[3])
		if want := fmt.Sprintf("/repos/%s/%s/contents/%s@%s", q[0], q[1], q[2], q[3]); err != nil ||
			string(content) != want {
			t.Errorf("FileAt(%v) = %q, %v, want %q", q, content, err, want)
		}
	}
}

// TestClientSharesAFileBetweenGoroutines: readers side by side are
// given one answer, for one request.
func TestClientSharesAFileBetweenGoroutines(t *testing.T) {
	t.Parallel()

	c, asked := contentsForge(t)

	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			content, found, err := c.FileAt(t.Context(), "acme", "canon", "held", firstCommit)
			if err != nil || !found || string(content) != heldBytes {
				t.Errorf("FileAt = %q, %v, %v", content, found, err)
			}
		})
	}

	readers.Wait()

	if got := asked.Load(); got != 1 {
		t.Errorf("the forge was asked %d times, want once", got)
	}
}
