package gitrepo_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/gittest"
)

// notesRefs lists every ref under refs/notes/, the place a staged
// ledger lives and must not outlive its release.
func notesRefs(r *gittest.Repo) string {
	return r.Git("for-each-ref", "--format=%(refname) %(objectname)", "refs/notes/")
}

// TestStage: notes written while staged land under a scratch ref
// git stores exactly as the ledger would, the ledger never moves, and
// discarding the copy leaves no scratch ref behind — with a ledger and without one
// (the chain not yet founded).
func TestStage(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name   string
		ledger bool
	}{
		{"an existing ledger is seeded, never moved", true},
		{"an absent ledger stays absent", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			stageOnce(t, tt.ledger)
		})
	}
}

// stageOnce stages a repository's ledger (or its absence), writes a
// note while staged, and proves the ledger never moved.
func stageOnce(t *testing.T, withLedger bool) {
	t.Helper()

	g := gittest.New(t)
	root := g.Commit("one")
	tip := g.Commit("two")

	if withLedger {
		g.Note(notesRef, root, []byte("founding"))
	}

	before := notesRefs(g)

	ledger := ledgerAt(t, g.Dir)

	staged, err := ledger.Stage(t.Context())
	if err != nil {
		t.Fatalf("Stage = %v", err)
	}

	if aerr := staged.AddNote(t.Context(), tip, []byte("staged")); aerr != nil {
		t.Fatal(aerr)
	}

	if got, nerr := staged.Note(t.Context(), tip); nerr != nil || string(got) != "staged\n" {
		t.Fatalf("staged note = %q, %v; want git's stored bytes", got, nerr)
	}

	if withLedger {
		if seeded, nerr := staged.Note(t.Context(), root); nerr != nil || string(seeded) != "founding\n" {
			t.Fatalf("the staged ledger does not carry the ledger's notes: %q, %v", seeded, nerr)
		}
	}

	if got := notesRefs(g); !strings.Contains(got, "stele-staging-") {
		t.Fatalf("no scratch ref while staged: %q", got)
	}

	if note, nerr := ledger.Note(t.Context(), tip); nerr != nil || note != nil {
		t.Fatalf("the ledger reads a note written to its copy: %q, %v", note, nerr)
	}

	if derr := staged.Discard(t.Context()); derr != nil {
		t.Fatalf("Discard = %v", derr)
	}

	if after := notesRefs(g); after != before {
		t.Fatalf("refs/notes/ moved: before %q, after %q", before, after)
	}
}

// TestStageOfABrokenRef: a ledger git cannot look up is an error
// naming the ref, never staged as a chain not yet founded, and no
// scratch ref is left behind.
func TestStageOfABrokenRef(t *testing.T) {
	t.Parallel()

	for name, file := range brokenLedgers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			g := gittest.New(t)
			g.Note(notesRef, g.Commit("one"), []byte("founding"))
			ledger := ledgerAt(t, g.Dir)
			breakLedger(t, g, file)

			staged, err := ledger.Stage(t.Context())
			if err == nil || !strings.HasPrefix(err.Error(), "gitrepo: looking up "+notesRef+": ") || staged != nil {
				t.Fatalf("Stage = %v, want an error naming %s", err, notesRef)
			}

			// Read as files: git lists no ref past a corrupt packed-refs.
			left, err := filepath.Glob(filepath.Join(g.Dir, ".git", "refs", "notes", "stele-staging-*"))
			if err != nil || len(left) != 0 {
				t.Fatalf("scratch refs left behind: %q, %v", left, err)
			}
		})
	}
}

// TestStageRefusals: every guard branch — a ledger that names no
// commit, a scratch ref git cannot create, a scratch ref git cannot
// delete.
func TestStageRefusals(t *testing.T) {
	t.Parallel()

	t.Run("the ledger names a ref that is gone", func(t *testing.T) {
		t.Parallel()

		g := gittest.New(t)
		g.Commit("one")
		g.Git("symbolic-ref", notesRef, "refs/notes/gone")

		_, err := ledgerAt(t, g.Dir).Stage(t.Context())
		if err == nil || !strings.Contains(err.Error(), " from "+notesRef+": ") {
			t.Fatalf("Stage = %v, want the seeding refusal naming the ledger", err)
		}
	})

	t.Run("seeding the scratch ref fails", func(t *testing.T) {
		t.Parallel()

		g := gittest.New(t)
		g.Note(notesRef, g.Commit("one"), []byte("founding"))
		g.Git("pack-refs", "--all")
		lockDir(t, filepath.Join(g.Dir, ".git", "refs", "notes"))

		_, err := ledgerAt(t, g.Dir).Stage(t.Context())
		if err == nil || !strings.Contains(err.Error(), "seeding refs/notes/stele-staging-") {
			t.Fatalf("Stage = %v, want the seeding refusal", err)
		}
	})

	t.Run("deleting the scratch ref fails", func(t *testing.T) {
		t.Parallel()

		g := gittest.New(t)
		g.Note(notesRef, g.Commit("one"), []byte("founding"))

		staged, err := ledgerAt(t, g.Dir).Stage(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		lockDir(t, filepath.Join(g.Dir, ".git", "refs", "notes"))

		if err := staged.Discard(t.Context()); err == nil ||
			!strings.Contains(err.Error(), "deleting refs/notes/stele-staging-") {
			t.Fatalf("Discard = %v, want the deletion refusal", err)
		}
	})
}

// lockDir makes dir read-only for the rest of the test, so git cannot
// take a ref lock in it, and restores it for cleanup.
func lockDir(t *testing.T, dir string) {
	t.Helper()

	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // G302: a test directory made read-only on purpose
		t.Fatal(err)
	}

	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o700) //nolint:gosec,errcheck // G302: restoring the test directory; best-effort cleanup
	})
}
