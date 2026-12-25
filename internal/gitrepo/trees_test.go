package gitrepo_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/gittest"
)

// releasedTree is a repository tagged v1.0.0 with an annotated tag, and
// a commit after it that changes the tree in every way a path can.
func releasedTree(t *testing.T) *gittest.Repo {
	t.Helper()

	src := gittest.New(t)

	put := func(path, content string) {
		t.Helper()

		full := filepath.Join(src.Dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, path := range []string{"api/a.txt", "api/deep/é.txt", "api/gone.txt", "api/l*nk.txt", "api/same.txt"} {
		put(path, "one\ntwo\n")
	}

	put("api/notes.md", "prose\n")
	src.Git("add", "-A")
	src.Git("commit", "-q", "-m", "feat: the first release")
	src.Git("tag", "-a", "v1.0.0", "-m", "v1.0.0")

	put("api/a.txt", "one\n")
	put("api/deep/é.txt", "two\n")
	put("api/new.txt", "one\n")
	put("api/notes.md", "other prose\n")
	src.Git("rm", "-q", "api/gone.txt")

	link := filepath.Join(src.Dir, "api", "l*nk.txt")
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink("a.txt", link); err != nil {
		t.Fatal(err)
	}

	src.Git("add", "-A")
	src.Git("commit", "-q", "-m", "feat: the second")

	return src
}

func openRepo(t *testing.T, dir string) *gitrepo.Repo {
	t.Helper()

	r, err := gitrepo.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}

	return r
}

func TestNamesBetweenTreesUnderPathspecs(t *testing.T) {
	t.Parallel()

	src := releasedTree(t)

	for _, tc := range []struct {
		name      string
		from      string
		pathspecs []string
		want      []string
	}{
		// Modified, not ASCII, deleted, replaced by a symlink and added;
		// the one that did not change is not among them.
		{
			name: "a glob names every way a path can change", from: "v1.0.0", pathspecs: []string{"api/*.txt"},
			want: []string{"api/a.txt", "api/deep/é.txt", "api/gone.txt", "api/l*nk.txt", "api/new.txt"},
		},
		{
			name: "several pathspecs are one question", from: "v1.0.0", pathspecs: []string{"*.md", "api/a.txt"},
			want: []string{"api/a.txt", "api/notes.md"},
		},
		{name: "a pathspec that matches nothing", from: "v1.0.0", pathspecs: []string{"schema/*"}},
		{
			name: "from the empty tree every path stands", pathspecs: []string{"api/deep", "api/same.txt"},
			want: []string{"api/deep/é.txt", "api/same.txt"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := openRepo(t, src.Dir).PathsBetween(t.Context(), tc.from, "HEAD", tc.pathspecs...)
			if err != nil {
				t.Fatalf("PathsBetween: %v", err)
			}

			if !slices.Equal(got, tc.want) {
				t.Errorf("PathsBetween() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFileAtRevision(t *testing.T) {
	t.Parallel()

	src := releasedTree(t)

	for _, tc := range []struct {
		name  string
		rev   string
		path  string
		want  string
		found bool
	}{
		{name: "found at an annotated tag", rev: "v1.0.0", path: "api/a.txt", want: "one\ntwo\n", found: true},
		{name: "found as a later revision holds it", rev: "HEAD", path: "api/a.txt", want: "one\n", found: true},
		{name: "a glob is read literally", rev: "v1.0.0", path: "api/l*nk.txt", want: "one\ntwo\n", found: true},
		{name: "a name that is not ASCII", rev: "HEAD", path: "api/deep/é.txt", want: "two\n", found: true},
		{name: "not found at that revision", rev: "HEAD", path: "api/gone.txt"},
		{name: "a symlink is not the file it names", rev: "HEAD", path: "api/l*nk.txt"},
		{name: "a directory of one file is not that file", rev: "HEAD", path: "api/deep"},
		{name: "a directory of several", rev: "HEAD", path: "api"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, found, err := openRepo(t, src.Dir).FileAt(t.Context(), tc.rev, tc.path)
			if err != nil {
				t.Fatalf("FileAt: %v", err)
			}

			if string(got) != tc.want || found != tc.found {
				t.Errorf("FileAt() = %q, %v; want %q, %v", got, found, tc.want, tc.found)
			}
		})
	}
}

// What cannot be read is an error by name. Read as an absence, it would
// say that a file is gone.
func TestTreeReadsRefuse(t *testing.T) {
	t.Parallel()

	changes := func(from, to string) func(*testing.T, *gitrepo.Repo) (bool, error) {
		return func(t *testing.T, r *gitrepo.Repo) (bool, error) {
			t.Helper()

			got, err := r.PathsBetween(t.Context(), from, to, "api")

			return len(got) != 0, err
		}
	}

	file := func(rev string) func(*testing.T, *gitrepo.Repo) (bool, error) {
		return func(t *testing.T, r *gitrepo.Repo) (bool, error) {
			t.Helper()

			got, found, err := r.FileAt(t.Context(), rev, "api/a.txt")

			return got != nil || found, err
		}
	}

	gone := func(t *testing.T, src *gittest.Repo) {
		t.Helper()

		if err := os.RemoveAll(src.Dir); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name  string
		spoil func(*testing.T, *gittest.Repo)
		read  func(*testing.T, *gitrepo.Repo) (bool, error)
		want  string
	}{
		{
			name: "names from a revision that does not exist", read: changes("nosuch", "HEAD"),
			want: "gitrepo: comparing the trees of nosuch and HEAD: ",
		},
		{
			name: "names in a repository that is gone", spoil: gone, read: changes("", "HEAD"),
			want: "gitrepo: naming the empty tree: ",
		},
		{
			name: "a file at a revision that does not exist", read: file("nosuch"),
			want: "gitrepo: comparing the trees of 4b825dc642cb6eb9a060e54bf8d69288fbee4904 and nosuch: ",
		},
		{
			name: "a file in a repository that is gone", spoil: gone, read: file("HEAD"),
			want: "gitrepo: naming the empty tree: ",
		},
		{
			name: "a file whose object the store lacks",
			spoil: func(t *testing.T, src *gittest.Repo) {
				t.Helper()

				oid := src.Git("rev-parse", "HEAD:api/a.txt")
				if err := os.Remove(filepath.Join(src.Dir, ".git", "objects", oid[:2], oid[2:])); err != nil {
					t.Fatal(err)
				}
			},
			read: file("HEAD"), want: "gitrepo: api/a.txt at HEAD: ",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			src := releasedTree(t)
			r := openRepo(t, src.Dir)

			if tc.spoil != nil {
				tc.spoil(t, src)
			}

			answered, err := tc.read(t, r)
			if answered || err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Errorf("answered %v, %v; want no answer and %q", answered, err, tc.want)
			}
		})
	}
}
