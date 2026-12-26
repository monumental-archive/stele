// An interrupted run ends the git it started, and leaves the repository
// as it found it (stele#592).

package gitrepo_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/gittest"
)

// silentRemote is a remote that takes a request and never answers it.
// It interrupts the run when the first one arrives.
func silentRemote(t *testing.T, interrupt context.CancelFunc) string {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		interrupt()
		<-r.Context().Done()
	}))
	// git's transport is a process of its own and may still hold its
	// connection.
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})

	return srv.URL + "/acme/widget.git"
}

func TestInterruptStopsAStartedGit(t *testing.T) {
	t.Parallel()

	g := gittest.New(t)
	tip := g.Commit("one")
	g.Note(notesRef, tip, []byte("founding"))

	t.Run("while git runs", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(t.Context())
		remote := silentRemote(t, cancel)

		if err := ledgerAt(t, g.Dir).FetchNotes(ctx, remote, ""); !errors.Is(err, context.Canceled) {
			t.Fatalf("FetchNotes = %v, want the context's error", err)
		}
	})

	t.Run("a commit asked about after the interrupt is not an absent one", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		if held, err := openAt(t, g.Dir).HasCommit(ctx, tip); held || !errors.Is(err, context.Canceled) {
			t.Fatalf("HasCommit = %v, %v, want the context's error", held, err)
		}
	})
}

// TestInterruptRestoresTheLedger: what a run changed in the repository
// to prove or stage something is put back after an interrupt too.
func TestInterruptRestoresTheLedger(t *testing.T) {
	t.Parallel()

	world := func(t *testing.T) (*gittest.Repo, *gitrepo.Ledger, string) {
		t.Helper()

		g := gittest.New(t)
		g.Note(notesRef, g.Commit("one"), []byte("founding"))

		return g, ledgerAt(t, g.Dir), notesRefs(g)
	}

	t.Run("after the push proof", func(t *testing.T) {
		t.Parallel()

		g, ledger, before := world(t)
		ctx, cancel := context.WithCancel(t.Context())
		remote := silentRemote(t, cancel)

		if err := ledger.DryRunPushNotes(ctx, attester(), remote, "", "HEAD"); !errors.Is(err, context.Canceled) {
			t.Fatalf("DryRunPushNotes = %v, want the context's error", err)
		}

		if after := notesRefs(g); after != before {
			t.Fatalf("refs/notes/ moved: before %q, after %q", before, after)
		}
	})

	t.Run("after staging", func(t *testing.T) {
		t.Parallel()

		g, ledger, before := world(t)
		ctx, cancel := context.WithCancel(t.Context())

		staged, err := ledger.Stage(ctx)
		if err != nil {
			t.Fatal(err)
		}

		if refs := notesRefs(g); !strings.Contains(refs, "stele-staging-") {
			t.Fatalf("no scratch ref while staged: %q", refs)
		}

		cancel()

		if err := staged.Discard(ctx); err != nil {
			t.Fatalf("Discard = %v", err)
		}

		if after := notesRefs(g); after != before {
			t.Fatalf("refs/notes/ moved: before %q, after %q", before, after)
		}
	})
}
