package gitfetch

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/gitrepo"
)

// countedSession is a session, how many times it has fetched, and the
// lines it has logged.
type countedSession struct {
	*Session

	fetches int
	logged  []string
}

// counting is a session over one world whose fetches are counted.
func counting(t *testing.T, w *world, want Want) *countedSession {
	t.Helper()

	s := &countedSession{}
	s.Session = &Session{
		Remote: func(owner, repo string) string {
			s.fetches++

			if owner != "acme" || repo != "widget" {
				return "file://" + filepath.Join(t.TempDir(), "nothing-here")
			}

			return w.src.URL()
		},
		Want: want,
		Log:  func(format string, args ...any) { s.logged = append(s.logged, fmt.Sprintf(format, args...)) },
	}
	t.Cleanup(func() { _ = s.Close() }) //nolint:errcheck // the test's own scratch

	return s
}

// TestSessionFetchesEachRepositoryOnce: a walk reads one repository
// many times and fetches it once.
func TestSessionFetchesEachRepositoryOnce(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	s := counting(t, &w, everything)

	refs, err := s.TagRefs(t.Context(), "acme", "widget")
	if err != nil || len(refs) != 3 {
		t.Fatalf("TagRefs = %v, %v", refs, err)
	}

	for _, ref := range refs {
		if _, _, err := s.ResolveTag(t.Context(), "acme", "widget", ref); err != nil {
			t.Fatalf("ResolveTag(%s) = %v", ref.Name, err)
		}
	}

	if got, err := s.TagCommit(t.Context(), "acme", "widget", "v1.0.0"); err != nil || got != w.merge {
		t.Fatalf("TagCommit = %s, %v", got, err)
	}

	if notes, found, err := s.ChainNotes(t.Context(), "acme", "widget", notesRef); err != nil || !found ||
		len(notes) != 2 {
		t.Fatalf("ChainNotes = %v, %v, %v", notes, found, err)
	}

	if h, err := s.Snapshot(t.Context(), "acme", "widget", "refs/heads/main", notesRef); err != nil || h.Start() != w.tip {
		t.Fatalf("Snapshot = %+v, %v", h, err)
	}

	if ok, err := s.IsAncestor(t.Context(), "acme", "widget", w.root, w.tip); err != nil || !ok {
		t.Fatalf("IsAncestor = %v, %v", ok, err)
	}

	if s.fetches != 1 {
		t.Fatalf("fetched %d times, want once", s.fetches)
	}

	if s.IgnoredFilter("acme", "widget") || s.FilterIgnored() != 0 {
		t.Fatal("a remote that honoured the filter was counted as ignoring it")
	}

	dir := s.repos["acme/widget"].dir

	if err := s.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}

	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Stat(%s) = %v — the session left a repository behind", dir, err)
	}
}

// TestSessionRemembersAFailedFetch: a repository the run could not
// see is not fetched again on every read, and every read of it says
// so in the fetch's own words.
func TestSessionRemembersAFailedFetch(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	s := counting(t, &w, everything)

	ref := gitrepo.TagRef{Name: "v1.0.0", ObjectSHA: w.signedSHA, Annotated: true}

	for name, read := range map[string]func() error{
		"TagRefs":    func() error { _, err := s.TagRefs(t.Context(), "acme", "gone"); return err },
		"ResolveTag": func() error { _, _, err := s.ResolveTag(t.Context(), "acme", "gone", ref); return err },
		"TagCommit":  func() error { _, err := s.TagCommit(t.Context(), "acme", "gone", "v1.0.0"); return err },
		"ChainNotes": func() error { _, _, err := s.ChainNotes(t.Context(), "acme", "gone", notesRef); return err },
		"Snapshot": func() error {
			_, err := s.Snapshot(t.Context(), "acme", "gone", "refs/heads/main", notesRef)
			return err
		},
		"IsAncestor": func() error { _, err := s.IsAncestor(t.Context(), "acme", "gone", w.root, w.tip); return err },
	} {
		if err := read(); err == nil || !errors.Is(err, ErrFetch) {
			t.Errorf("%s = %v, want the failed fetch", name, err)
		}
	}

	if s.fetches != 1 {
		t.Fatalf("fetched %d times, want once", s.fetches)
	}
}

func TestSessionRefusals(t *testing.T) {
	t.Parallel()

	w := newWorld(t)

	_, err := (&Session{Want: everything}).Repo(t.Context(), "acme", "widget")
	if err == nil ||
		!strings.Contains(err.Error(), "names no remote") {
		t.Fatalf("Repo without a remote = %v", err)
	}

	s := counting(t, &w, everything)

	// Read from the store it would be an empty ledger: a chain nobody
	// founded, where the truth is that nobody fetched it.
	const unfetched = `gitfetch: the walk asked for refs/notes/other, but this session fetched ["refs/notes/commits"]`

	_, _, err = s.ChainNotes(t.Context(), "acme", "widget", "refs/notes/other")
	if err == nil || err.Error() != unfetched {
		t.Fatalf("ChainNotes(other ref) = %v, want %q", err, unfetched)
	}

	h, err := s.Snapshot(t.Context(), "acme", "widget", "refs/heads/main", "refs/notes/other")
	if err == nil || h != nil || err.Error() != unfetched {
		t.Fatalf("Snapshot(other ref) = %v, %v, want %q", h, err, unfetched)
	}

	if s.fetches != 0 {
		t.Fatal("a refused read fetched anyway")
	}

	err = (&Session{Fetcher: &Fetcher{Git: filepath.Join(t.TempDir(), "no-git")}}).Check(t.Context())
	if !errors.Is(err, ErrGit) {
		t.Fatalf("Check = %v, want the git refusal", err)
	}

	if err := (&Session{}).Check(t.Context()); err != nil {
		t.Fatalf("Check = %v on a machine whose git runs this suite", err)
	}
}

// TestSessionCountsAndSaysAnIgnoredFilter: an ignored filter is
// repeated in the walk's own output and counted for its report.
func TestSessionCountsAndSaysAnIgnoredFilter(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	w.src.Git("config", "uploadpack.allowFilter", "false")

	s := counting(t, &w, everything)

	if _, err := s.Repo(t.Context(), "acme", "widget"); err != nil {
		t.Fatalf("Repo = %v", err)
	}

	if !s.IgnoredFilter("acme", "widget") || s.IgnoredFilter("acme", "elsewhere") {
		t.Fatal("IgnoredFilter must answer for the fetched repository, and false for one never fetched")
	}

	const said = "gitfetch: acme/widget ignored the commits-only filter — the walk is still correct," +
		" the download was larger"

	if s.FilterIgnored() != 1 || len(s.logged) != 2 ||
		!strings.HasPrefix(s.logged[0], "gitfetch: acme/widget fetched in ") || s.logged[1] != said {
		t.Fatalf("FilterIgnored = %d, logged %q", s.FilterIgnored(), s.logged)
	}
}

func TestGitHubRemote(t *testing.T) {
	t.Parallel()

	if got := GitHubRemote("https://github.com")("acme", "widget"); got != "https://github.com/acme/widget.git" {
		t.Fatalf("GitHubRemote = %s", got)
	}
}
