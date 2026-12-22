package gitrepo_test

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/gitrepo"
)

func snapshotAt(t *testing.T, r *gitrepo.Repo, ref string) *chain.History {
	t.Helper()

	s, err := r.Snapshot(t.Context(), ref, notesRef)
	if err != nil {
		t.Fatalf("Snapshot(%s) = %v", ref, err)
	}

	return s
}

// assertNotes requires the snapshot's ledger to be exactly these notes.
func assertNotes(t *testing.T, s *chain.History, want map[string]string) {
	t.Helper()

	for rev, note := range want {
		if got := s.Note(rev); string(got) != note {
			t.Errorf("Note(%s) = %q, want %q", rev, got, note)
		}
	}

	noted := slices.Sorted(slices.Values(s.Noted()))
	if revs := slices.Sorted(maps.Keys(want)); !slices.Equal(noted, revs) {
		t.Errorf("Noted = %v, want %v", noted, revs)
	}
}

// TestSnapshotAnswers: the history of a line with a merge on it, taken
// by a ref, by a full revision, and from below the tip.
func TestSnapshotAnswers(t *testing.T) {
	t.Parallel()

	w := newTagWorld(t)
	r := openAt(t, w.repo.Dir)
	onMain := w.repo.Git("rev-parse", w.merge+"^1")
	sideNote := []byte("a note off the line\n\n  indented, 0x01: \x01\n")
	w.repo.Note(notesRef, w.side, sideNote)

	off := func(rev, start string) string {
		return "chain: " + rev + " is not on the first-parent line of " + start
	}

	tests := []struct {
		name, ref, start string
		// parents is what Parent answers per revision; refused is what
		// it says instead, message for message.
		parents, refused map[string]string
	}{
		{
			name: "by ref", ref: "refs/heads/main", start: w.tip,
			parents: map[string]string{w.tip: w.merge, w.merge: onMain, onMain: w.root, w.root: ""},
			refused: map[string]string{w.side: off(w.side, w.tip), "": off("", w.tip)},
		},
		{
			name: "by a full revision", ref: w.tip, start: w.tip,
			parents: map[string]string{w.tip: w.merge},
			refused: map[string]string{w.side: off(w.side, w.tip)},
		},
		{
			name: "from below the tip", ref: w.merge, start: w.merge,
			parents: map[string]string{w.merge: onMain, w.root: ""},
			refused: map[string]string{w.tip: off(w.tip, w.merge)},
		},
		{
			name: "from the merged side", ref: "refs/heads/side", start: w.side,
			parents: map[string]string{w.side: w.root, w.root: ""},
			refused: map[string]string{w.merge: off(w.merge, w.side)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			s := snapshotAt(t, r, tt.ref)

			if s.Start() != tt.start {
				t.Errorf("Start = %s, want %s", s.Start(), tt.start)
			}

			for rev, want := range tt.parents {
				if got, err := s.Parent(rev); err != nil || got != want {
					t.Errorf("Parent(%s) = %q, %v, want %q", rev, got, err, want)
				}
			}

			for rev, want := range tt.refused {
				if got, err := s.Parent(rev); err == nil || err.Error() != want {
					t.Errorf("Parent(%s) = %q, %v, want %q", rev, got, err, want)
				}
			}

			// The ledger is whole whatever the line: a note is answered
			// for a revision off it too, in the bytes git stored.
			assertNotes(t, s, map[string]string{
				w.tip: string(w.jsonNote) + "\n", w.root: string(w.scaffoldNote), w.side: string(sideNote),
			})

			if got := s.Note(w.merge); got != nil {
				t.Errorf("Note(%s) = %q, want nil: it carries none", w.merge, got)
			}
		})
	}
}

// TestSnapshotDoesNotChange: neither the repository moving on nor a
// caller writing into an answer reaches a snapshot already taken.
func TestSnapshotDoesNotChange(t *testing.T) {
	t.Parallel()

	w := newTagWorld(t)
	r := openAt(t, w.repo.Dir)
	s := snapshotAt(t, r, "refs/heads/main")
	before := string(s.Note(w.tip))

	next := w.repo.Commit("feat: after the snapshot")
	w.repo.Note(notesRef, w.tip, []byte("replaced"))
	w.repo.Note(notesRef, w.merge, []byte("added"))

	s.Note(w.tip)[0] = 'X'
	s.Noted()[0] = "overwritten"

	if s.Start() != w.tip || string(s.Note(w.tip)) != before || s.Note(w.merge) != nil {
		t.Errorf("the snapshot changed: start %s, tip note %q, merge note %q", s.Start(), s.Note(w.tip), s.Note(w.merge))
	}

	if noted := s.Noted(); len(noted) != 2 || slices.Contains(noted, "overwritten") {
		t.Errorf("Noted = %v, want the two notes it was taken with", noted)
	}

	if _, err := s.Parent(next); err == nil {
		t.Error("the snapshot answered for a commit made after it")
	}

	// A new one sees all of it.
	if now := snapshotAt(t, r, "refs/heads/main"); now.Start() != next || string(now.Note(w.merge)) != "added\n" {
		t.Errorf("a new snapshot starts at %s with merge note %q", now.Start(), now.Note(w.merge))
	}
}

// TestSnapshotReadsTheLedgerNamed: one repository, two branches, two
// ledgers. One commit carries a different note in each, and a history
// holds the notes of the ref it was read for and none of the other's.
func TestSnapshotReadsTheLedgerNamed(t *testing.T) {
	t.Parallel()

	w := newTagWorld(t)
	w.repo.Note("refs/notes/chain/side", w.root, []byte("side's note"))

	r := openAt(t, w.repo.Dir)

	assertNotes(t, snapshotAt(t, r, "refs/heads/side"), map[string]string{
		w.tip: string(w.jsonNote) + "\n", w.root: string(w.scaffoldNote),
	})

	side, err := r.Snapshot(t.Context(), "refs/heads/side", "refs/notes/chain/side")
	if err != nil {
		t.Fatalf("Snapshot = %v", err)
	}

	assertNotes(t, side, map[string]string{w.root: "side's note\n"})
}

// TestSnapshotOfAnUnfoundedLedger: no notes ref on the repository is an
// empty ledger, never a refusal.
func TestSnapshotOfAnUnfoundedLedger(t *testing.T) {
	t.Parallel()

	fx := repo(t)

	s, err := openAt(t, fx.dir).Snapshot(t.Context(), "refs/heads/main", "refs/notes/absent")
	if err != nil {
		t.Fatalf("Snapshot = %v", err)
	}

	if s.Note(fx.tip) != nil || len(s.Noted()) != 0 {
		t.Errorf("Note = %q, Noted = %v, want an empty ledger", s.Note(fx.tip), s.Noted())
	}
}

// TestSnapshotRefusals: a history that could not be read whole is not
// taken at all, so no walk starts over part of one.
func TestSnapshotRefusals(t *testing.T) {
	t.Parallel()

	loose := func(t *testing.T, dir, oid string) {
		t.Helper()

		if err := os.Remove(filepath.Join(dir, ".git", "objects", oid[:2], oid[2:])); err != nil {
			t.Fatal(err)
		}
	}

	for _, tt := range []struct {
		name string
		// spoil breaks the repository before the read.
		spoil func(t *testing.T, fx fixture)
		ref   string
		want  string
	}{
		{
			name: "a ref that does not resolve",
			ref:  "refs/heads/absent",
			want: "gitrepo: resolve refs/heads/absent: ",
		},
		{
			name: "a commit missing from the line",
			spoil: func(t *testing.T, fx fixture) {
				t.Helper()
				loose(t, fx.dir, fx.root)
			},
			want: "gitrepo: first-parent line of ",
		},
		{
			name: "a notes ref that is not one",
			spoil: func(t *testing.T, fx fixture) {
				t.Helper()

				git := gitCmd(t, fx.dir)
				git("update-ref", notesRef, git("notes", "list", fx.tip))
			},
			want: "gitrepo: notes list: ",
		},
		{
			name: "a note whose blob is gone",
			spoil: func(t *testing.T, fx fixture) {
				t.Helper()
				loose(t, fx.dir, gitCmd(t, fx.dir)("notes", "list", fx.tip))
			},
			want: "gitrepo: blob ",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fx := repo(t)
			if tt.spoil != nil {
				tt.spoil(t, fx)
			}

			r := openAt(t, fx.dir)

			ref := tt.ref
			if ref == "" {
				ref = "refs/heads/main"
			}

			s, err := r.Snapshot(t.Context(), ref, notesRef)
			if err == nil || s != nil || !strings.HasPrefix(err.Error(), tt.want) {
				t.Fatalf("Snapshot = %v, %v, want a refusal starting %q", s, err, tt.want)
			}
		})
	}
}

// TestSnapshotRefusesALineItCannotRead: a git whose rev-list answers
// something else is refused, never read as a short line. Not parallel:
// PATH is the process's.
func TestSnapshotRefusesALineItCannotRead(t *testing.T) {
	fx := repo(t)

	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}

	bin := t.TempDir()
	script := "#!/bin/sh\ncase \"$*\" in *rev-list*) echo 'not a commit'; exit 0;; esac\nexec '" + git + "' \"$@\"\n"

	//nolint:gosec // G306: the stand-in must be executable
	if werr := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o700); werr != nil {
		t.Fatal(werr)
	}

	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	r, err := gitrepo.Open(t.Context(), fx.dir)
	if err != nil {
		t.Fatal(err)
	}

	want := `gitrepo: rev-list line "not a commit" is not a commit and its parents`
	if s, err := r.Snapshot(t.Context(), "refs/heads/main", notesRef); err == nil || s != nil || err.Error() != want {
		t.Fatalf("Snapshot = %v, %v, want %q", s, err, want)
	}
}
