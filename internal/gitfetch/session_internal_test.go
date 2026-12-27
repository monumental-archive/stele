package gitfetch

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/standin"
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
	closeAtEnd(t, s)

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

	targets := map[string]string{"v1.0.0": w.merge, "v0.9.0": w.root, "v0.1.0": w.root}

	for _, ref := range refs {
		target, obj, err := s.ResolveTag(t.Context(), "acme", "widget", ref)
		if err != nil || target != targets[ref.Name] || (obj != nil) != ref.Annotated {
			t.Fatalf("ResolveTag(%s) = %q, %+v, %v, want %s", ref.Name, target, obj, err, targets[ref.Name])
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
// so in the fetch's own words and answers nothing beside them.
func TestSessionRemembersAFailedFetch(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	s := counting(t, &w, everything)

	ref := gitrepo.TagRef{Name: "v1.0.0", ObjectSHA: w.signedSHA, Annotated: true}

	// Each read says whether it answered anything beside its error.
	for name, read := range map[string]func() (bool, error){
		"TagRefs": func() (bool, error) {
			refs, err := s.TagRefs(t.Context(), "acme", "gone")
			return refs != nil, err
		},
		"ResolveTag": func() (bool, error) {
			target, obj, err := s.ResolveTag(t.Context(), "acme", "gone", ref)
			return target != "" || obj != nil, err
		},
		"TagCommit": func() (bool, error) {
			target, err := s.TagCommit(t.Context(), "acme", "gone", "v1.0.0")
			return target != "", err
		},
		"ChainNotes": func() (bool, error) {
			notes, found, err := s.ChainNotes(t.Context(), "acme", "gone", notesRef)
			return notes != nil || found, err
		},
		"Snapshot": func() (bool, error) {
			h, err := s.Snapshot(t.Context(), "acme", "gone", "refs/heads/main", notesRef)
			return h != nil, err
		},
		"IsAncestor": func() (bool, error) {
			return s.IsAncestor(t.Context(), "acme", "gone", w.root, w.tip)
		},
	} {
		if answered, err := read(); answered || !errors.Is(err, ErrFetch) {
			t.Errorf("%s = answered %v, %v, want the failed fetch alone", name, answered, err)
		}
	}

	if s.fetches != 1 {
		t.Fatalf("fetched %d times, want once", s.fetches)
	}
}

// TestSessionRemembersEveryRepository: what one repository's fetch came
// to is kept when another's is added, fetched and failed alike.
func TestSessionRemembersEveryRepository(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	gone := "file://" + filepath.Join(t.TempDir(), "nothing-here")
	remotes := map[string]string{"widget": w.src.URL(), "gadget": w.src.URL(), "gone": gone, "lost": gone}
	fetches := map[string]int{}

	s := &Session{
		Remote: func(_, repo string) string {
			fetches[repo]++

			return remotes[repo]
		},
		Want: everything,
	}
	closeAtEnd(t, s)

	for range 2 {
		for repo, remote := range remotes {
			if _, err := s.Repo(t.Context(), "acme", repo); errors.Is(err, ErrFetch) != (remote == gone) {
				t.Fatalf("Repo(%s) = %v", repo, err)
			}
		}
	}

	if want := map[string]int{"widget": 1, "gadget": 1, "gone": 1, "lost": 1}; !maps.Equal(fetches, want) {
		t.Fatalf("fetches = %v, want each repository once", fetches)
	}
}

// TestSessionCloseSaysWhatItLeftBehind: every repository that could not
// be removed is named, and the session is done with it all the same.
func TestSessionCloseSaysWhatItLeftBehind(t *testing.T) {
	t.Parallel()

	// os.RemoveAll refuses a path that ends in a dot.
	one, two := t.TempDir()+"/.", t.TempDir()+"/."
	s := &Session{repos: map[string]*Fetched{"acme/widget": {dir: one}, "acme/gadget": {dir: two}}}

	err := s.Close()
	if err == nil || !strings.Contains(err.Error(), "gitfetch: removing "+one+": ") ||
		!strings.Contains(err.Error(), "gitfetch: removing "+two+": ") {
		t.Fatalf("Close = %v, want both directories named", err)
	}

	if err := s.Close(); err != nil {
		t.Fatalf("a second Close = %v, want nothing left to remove", err)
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

	notes, found, err := s.ChainNotes(t.Context(), "acme", "widget", "refs/notes/other")
	if err == nil || notes != nil || found || err.Error() != unfetched {
		t.Fatalf("ChainNotes(other ref) = %v, %v, %v, want %q", notes, found, err, unfetched)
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

// TestDefaultBranch: the branch a remote's HEAD names, fetched with its
// history; none where HEAD names none; and no answer from a session that
// did not ask.
func TestDefaultBranch(t *testing.T) {
	t.Parallel()

	own := gittest.New(t)
	tip := own.Commit("feat: one")
	own.Git("branch", "-m", "main", "trunk")
	own.Git("branch", "main")

	detached := gittest.New(t)
	detached.Commit("feat: one")
	detached.Git("checkout", "-q", "--detach")

	// A HEAD that points outside the branches names none either.
	elsewhere := gittest.New(t)
	elsewhere.Commit("feat: one")
	elsewhere.Git("update-ref", "refs/other/line", "HEAD")
	elsewhere.Git("symbolic-ref", "HEAD", "refs/other/line")

	remotes := map[string]string{
		"own": own.URL(), "detached": detached.URL(), "empty": gittest.New(t).URL(), "elsewhere": elsewhere.URL(),
		"gone": "file:///nowhere",
	}

	s := &Session{
		Remote: func(_, repo string) string { return remotes[repo] },
		Want:   Want{DefaultBranch: true, NotesRefs: []string{notesRef}},
	}
	defer func() { _ = s.Close() }() //nolint:errcheck // the answers are under test

	for repo, want := range map[string]string{
		"own": "refs/heads/trunk", "detached": "", "empty": "", "elsewhere": "",
	} {
		if got, named, err := s.DefaultBranch(t.Context(), "acme", repo); err != nil || got != want || named != (want != "") {
			t.Errorf("%s: DefaultBranch = %q, %v, %v, want %q", repo, got, named, err, want)
		}
	}

	r, err := s.Repo(t.Context(), "acme", "own")
	if err != nil {
		t.Fatal(err)
	}

	if got, terr := r.Tip(t.Context(), "refs/heads/trunk"); terr != nil || got != tip {
		t.Errorf("Tip(trunk) = %q, %v, want %s", got, terr, tip)
	}

	if _, terr := r.Tip(t.Context(), "refs/heads/main"); terr == nil {
		t.Error("a branch nobody asked for was fetched")
	}

	if got, named, gerr := s.DefaultBranch(t.Context(), "acme", "gone"); !errors.Is(gerr, ErrFetch) || got != "" || named {
		t.Errorf("DefaultBranch of a remote that is not there = %q, %v, %v", got, named, gerr)
	}

	unasked := &Session{Want: Want{Tags: true}}
	if got, named, uerr := unasked.DefaultBranch(t.Context(), "acme", "own"); got != "" || named || uerr == nil ||
		uerr.Error() != "gitfetch: the walk asked for the default branch, but this session did not" {
		t.Errorf("a session that did not ask answered %v", uerr)
	}
}

// TestReadAdvertisement: each ref a remote lists, the branch its own HEAD
// names, and nothing of a line that lists none.
func TestReadAdvertisement(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, listing, head string
		refs                []string
	}{
		{
			name: "a branch", listing: "ref: refs/heads/trunk\tHEAD\nabc\tHEAD\nabc\trefs/notes/commits\n",
			head: "refs/heads/trunk", refs: []string{"HEAD", "refs/heads/trunk", "refs/notes/commits"},
		},
		{name: "a line that lists none", listing: "not a ref\nabc\trefs/heads/main\n", refs: []string{"refs/heads/main"}},
		{name: "a HEAD outside the branches", listing: "ref: refs/other/line\tHEAD\n"},
		{
			name: "another's HEAD",
			listing: "ref: refs/heads/a\trefs/remotes/origin/HEAD\nref: refs/heads/b\tBISECT_HEAD\n" +
				"ref: refs/other/line\trefs/remotes/other/HEAD\n",
		},
		{name: "nothing"},
	} {
		has := readAdvertisement(tt.listing)
		if refs := slices.Sorted(maps.Keys(has.refs)); has.head != tt.head || !slices.Equal(refs, tt.refs) {
			t.Errorf("%s: head %q, refs %q, want %q, %q", tt.name, has.head, refs, tt.head, tt.refs)
		}
	}
}

// TestTheDefaultBranchBesideOthers: a want may name more than the branch
// HEAD does.
func TestTheDefaultBranchBesideOthers(t *testing.T) {
	t.Parallel()

	r := gittest.New(t)
	r.Commit("feat: one")

	for _, name := range []string{"trunk", "release", "topic"} {
		r.Git("branch", name)
	}

	r.Git("checkout", "-q", "trunk")

	for _, tt := range []struct {
		want Want
		has  []string
	}{
		{Want{DefaultBranch: true}, []string{"trunk"}},
		{Want{DefaultBranch: true, Branches: []string{"refs/heads/release"}}, []string{"release", "trunk"}},
		{Want{DefaultBranch: true, Heads: true}, []string{"main", "release", "topic", "trunk"}},
	} {
		f := fetch(t, &Fetcher{}, r.URL(), "", tt.want)

		var got []string

		for _, name := range []string{"main", "release", "topic", "trunk"} {
			if _, err := f.Repo.Tip(t.Context(), "refs/heads/"+name); err == nil {
				got = append(got, name)
			}
		}

		if f.DefaultBranch != "refs/heads/trunk" || !slices.Equal(got, tt.has) {
			t.Errorf("%+v brought %q and named %q, want %q and trunk", tt.want, got, f.DefaultBranch, tt.has)
		}
	}
}

// TestTagsNobodyAskedFor: git lists a tag called HEAD to one who asks for
// HEAD, and refuses a shallow fetch of a tag pattern alone that matches
// nothing. A want that names no tag meets neither.
func TestTagsNobodyAskedFor(t *testing.T) {
	t.Parallel()

	tagged, tagless := gittest.New(t), gittest.New(t)
	tagged.Git("update-ref", "refs/tags/HEAD", tagged.Commit("feat: one"))
	tagless.Commit("feat: one")

	f := fetch(t, &Fetcher{}, tagged.URL(), "", Want{DefaultBranch: true})
	if refs, err := f.Repo.TagRefs(t.Context()); err != nil || len(refs) != 0 {
		t.Errorf("a want for the default branch brought the tags %v, %v", refs, err)
	}

	// Nothing is there to fetch, which is an answer.
	f = fetch(t, &Fetcher{}, tagless.URL(), "", Want{Branches: []string{"refs/heads/gone"}, Shallow: true})
	if _, err := f.Repo.Tip(t.Context(), "refs/heads/gone"); err == nil {
		t.Error("a branch the remote does not have was read")
	}
}

// TestEveryBranchIsAskedForAtOnce: a want that names no ref asks the
// remote nothing before it fetches.
func TestEveryBranchIsAskedForAtOnce(t *testing.T) {
	t.Parallel()

	onPath, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}

	r := gittest.New(t)
	r.Commit("feat: one")

	git := plantGit(t, &standin.Spec{PassOn: onPath})
	fetch(t, &Fetcher{Git: git}, r.URL(), "", Want{Heads: true})

	for _, call := range standin.Calls(t, filepath.Dir(git)) {
		if slices.Contains(call.Args, "ls-remote") {
			t.Errorf("the run asked %v", call)
		}
	}
}

// FuzzReadAdvertisement: whatever a remote lists, the branch read from it
// is a branch it listed as its HEAD, and one of the refs it has.
func FuzzReadAdvertisement(f *testing.F) {
	for _, seed := range []string{
		"ref: refs/heads/trunk\tHEAD\nabc\tHEAD\nabc\trefs/heads/trunk\n",
		"abc\tHEAD\n",
		"ref: refs/other/line\tHEAD\nabc\tHEAD\n",
		"ref: refs/heads/main\trefs/remotes/origin/HEAD\n",
		"warning: no tab here\n",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, listing string) {
		has := readAdvertisement(listing)
		if has.head == "" {
			return
		}

		if !has.refs[has.head] || !strings.HasPrefix(has.head, "refs/heads/") ||
			!strings.Contains(listing, "ref: "+has.head+"\t"+headRef) {
			t.Errorf("read %q from %q, with %v", has.head, listing, has.refs)
		}
	})
}
