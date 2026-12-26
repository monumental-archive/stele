// Compatibility records end to end (stele#665), over repositories built
// here with real git: which files are records, and what stands in one at
// a revision, are git's answers, and a scripted git would leave the seam
// they sit on untested.

package derivecmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gittest"
)

// recordRepo is a repository whose first commit holds files and is
// released as v1.0.0.
func recordRepo(t *testing.T, files map[string]string) *gittest.Repo {
	t.Helper()

	src := gittest.New(t)
	land(t, src, "feat: the first release", files)
	src.Git("tag", "-a", "v1.0.0", "-m", "v1.0.0")

	return src
}

// land commits files, an empty text being a file removed.
func land(t *testing.T, src *gittest.Repo, message string, files map[string]string) {
	t.Helper()

	for path, content := range files {
		full := filepath.Join(src.Dir, path)

		if content == "" {
			src.Git("rm", "-q", path)

			continue
		}

		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}

		write(t, full, content)
	}

	src.Git("add", "-A")
	src.Git("commit", "-q", "--allow-empty", "-m", message)
}

// link commits path as a symlink to another file.
func link(t *testing.T, src *gittest.Repo, message, path, to string) {
	t.Helper()

	full := filepath.Join(src.Dir, path)
	if err := os.RemoveAll(full); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(to, full); err != nil {
		t.Fatal(err)
	}

	land(t, src, message, nil)
}

// deriveIn runs one history mode on a real repository.
func deriveIn(t *testing.T, src *gittest.Repo, mode string, args ...string) outcome {
	t.Helper()

	var stdout, stderr bytes.Buffer

	code := runDeriveIn(t, newDeriveTestEnv(t), append([]string{mode, "--git-dir", src.Dir}, args...), &stdout, &stderr)

	return outcome{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

// Every row lands a fix, which alone is a patch, over a release that
// recorded two files. It asserts stdout whole: the measurement a caller
// decodes, and the version it leads to.
func TestDeriveVersionReadsRecords(t *testing.T) {
	t.Parallel()

	const (
		previous = `previous={"exists":true,"version":"1.0.0","tag":"v1.0.0","forgeAsked":false}` + "\n"
		kept     = `{"path":"api/b.txt","recorded":1,"lost":0}`
		major    = "bump=major\ndeclared=false\nrelease=true\nversion=2.0.0\ntag=v2.0.0\n"
		patch    = "bump=patch\ndeclared=false\nrelease=true\nversion=1.0.1\ntag=v1.0.1\n"
	)

	records := func(list string) string { return previous + "records=[" + list + "]\n" }
	declared := []string{"--compat-record", "api/*.txt"}

	for _, tc := range []struct {
		name   string
		change func(*testing.T, *gittest.Repo)
		args   []string
		want   string
	}{
		{
			name: "a changed line",
			change: func(t *testing.T, src *gittest.Repo) {
				t.Helper()
				land(t, src, "fix: a thing", map[string]string{"api/a.txt": "one\n2\nthree\n"})
			},
			args: declared, want: records(`{"path":"api/a.txt","recorded":3,"lost":1},`+kept) + major,
		},
		{
			name: "a removed file",
			change: func(t *testing.T, src *gittest.Repo) {
				t.Helper()
				land(t, src, "fix: a thing", map[string]string{"api/a.txt": ""})
			},
			args: declared, want: records(`{"path":"api/a.txt","recorded":3,"lost":3},`+kept) + major,
		},
		{
			name: "a record replaced by a symlink",
			change: func(t *testing.T, src *gittest.Repo) {
				t.Helper()
				link(t, src, "fix: a thing", "api/a.txt", "b.txt")
			},
			args: declared, want: records(`{"path":"api/a.txt","recorded":3,"lost":3},`+kept) + major,
		},
		{
			name: "re-sorted lines",
			change: func(t *testing.T, src *gittest.Repo) {
				t.Helper()
				land(t, src, "fix: a thing", map[string]string{"api/a.txt": "two\nfour\nthree\n\none\n"})
			},
			args: declared, want: records(`{"path":"api/a.txt","recorded":3,"lost":0},`+kept) + patch,
		},
		{
			name: "a line changed and restored within the range",
			change: func(t *testing.T, src *gittest.Repo) {
				t.Helper()
				land(t, src, "chore: break it", map[string]string{"api/a.txt": "one\n"})
				land(t, src, "fix: a thing", map[string]string{"api/a.txt": "one\ntwo\n\nthree\n"})
			},
			args: declared, want: records(`{"path":"api/a.txt","recorded":3,"lost":0},`+kept) + patch,
		},
		{
			name: "an empty line removed",
			change: func(t *testing.T, src *gittest.Repo) {
				t.Helper()
				land(t, src, "fix: a thing", map[string]string{"api/a.txt": "one\ntwo\nthree\n"})
			},
			args: declared, want: records(`{"path":"api/a.txt","recorded":3,"lost":0},`+kept) + patch,
		},
		{
			name: "no file under the pattern",
			change: func(t *testing.T, src *gittest.Repo) {
				t.Helper()
				land(t, src, "fix: a thing", map[string]string{"api/a.txt": ""})
			},
			args: []string{"--compat-record", "schema/*"}, want: records("") + patch,
		},
		// The first declared pattern names a file the base holds as a
		// symlink, which recorded nothing and is no record.
		{
			name: "several patterns, and a base that holds a symlink",
			change: func(t *testing.T, src *gittest.Repo) {
				t.Helper()
				land(t, src, "fix: a thing", map[string]string{"api/a.txt": "one\ntwo\n"})
			},
			args: []string{"--compat-record", "a-link", "--compat-record", "api/a.txt"},
			want: records(`{"path":"api/a.txt","recorded":3,"lost":1}`) + major,
		},
		{
			name: "a ref that is not the tip",
			change: func(t *testing.T, src *gittest.Repo) {
				t.Helper()
				land(t, src, "fix: a thing", nil)
				land(t, src, "fix: break it", map[string]string{"api/a.txt": ""})
			},
			args: append([]string{"--ref", "HEAD~1"}, declared...),
			want: records(`{"path":"api/a.txt","recorded":3,"lost":0},`+kept) + patch,
		},
		{
			name: "no record declared",
			change: func(t *testing.T, src *gittest.Repo) {
				t.Helper()
				land(t, src, "fix: a thing", map[string]string{"api/a.txt": ""})
			},
			want: previous + patch,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			src := gittest.New(t)
			land(t, src, "feat: the record's neighbour", map[string]string{
				"api/a.txt": "one\ntwo\n\nthree\n", "api/b.txt": "kept\n",
			})
			link(t, src, "feat: the first release", "a-link", "api/b.txt")
			src.Git("tag", "-a", "v1.0.0", "-m", "v1.0.0")
			tc.change(t, src)

			got := deriveIn(t, src, deriveVersion, tc.args...)

			_, reported, _ := strings.Cut(got.stdout, " in range\n")
			if got.code != command.ExitOK || reported != tc.want {
				t.Errorf("derive version = %d\n%s\nwant\n%s\nstderr: %s", got.code, reported, tc.want, got.stderr)
			}
		})
	}

	t.Run("no base release", func(t *testing.T) {
		t.Parallel()

		src := gittest.New(t)
		land(t, src, "feat: a thing", map[string]string{"api/a.txt": "one\n"})

		got := deriveIn(t, src, deriveVersion, declared...)
		if want := "records=[]\nbump=minor\n"; got.code != command.ExitOK || !strings.Contains(got.stdout, want) {
			t.Errorf("derive version = %d\n%s\nwant it to hold\n%s", got.code, got.stdout, want)
		}
	})
}

// One repository with one lost line, read by every mode that derives a
// version: they take the vote from one place, so no two can differ. The
// mirror already carries the version being cut, which `bump --check`
// calls pending and any other derivation drift.
func TestDeriveModesAgreeOnARecordsVote(t *testing.T) {
	t.Parallel()

	src := recordRepo(t, map[string]string{
		"api/a.txt":  "one\ntwo\n",
		"Cargo.toml": "[package]\nname = \"widget\"\nversion = \"1.0.0\"\n",
	})
	land(t, src, "fix: a thing", map[string]string{
		"api/a.txt":  "one\n",
		"Cargo.toml": "[package]\nname = \"widget\"\nversion = \"2.0.0\"\n",
	})

	const lost = "- `api/a.txt`: 1 of the 2 lines v1.0.0 recorded are changed or gone"

	for _, tc := range []struct {
		mode string
		args []string
		want []string
	}{
		{mode: deriveVersion, want: []string{"version=2.0.0\n"}},
		{mode: deriveNotes, want: []string{"## 2.0.0 - ", "### Breaking\n\n" + lost + "\n\n### Fixed\n\n- a thing\n"}},
		{mode: deriveBump, args: []string{"--check"}, want: []string{"check=pending\n", "2.0.0"}},
		{
			mode: deriveReleasePlan,
			want: []string{
				`"version":"2.0.0"`, `"records":[{"path":"api/a.txt","recorded":2,"lost":1}]`, `### Breaking\n\n` + lost,
			},
		},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()

			got := deriveIn(t, src, tc.mode, append([]string{"--compat-record", "api"}, tc.args...)...)
			if got.code != command.ExitOK {
				t.Fatalf("derive %s = %d\nstdout: %s\nstderr: %s", tc.mode, got.code, got.stdout, got.stderr)
			}

			for _, want := range tc.want {
				if !strings.Contains(got.stdout, want) {
					t.Errorf("derive %s =\n%s\nwant it to hold\n%s", tc.mode, got.stdout, want)
				}
			}
		})
	}
}

// A break a record shows needs a heading, so a mode that renders notes
// refuses a run that gives none, before it reads anything. A mode that
// renders none has nothing to print and takes the flag alone.
func TestRecordsNeedABreakingHeading(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{deriveNotes, deriveReleasePlan} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			e := newDeriveTestEnv(t)
			e.openDeriveGit = func(context.Context, string) (deriveHistory, error) {
				t.Error("the history was opened")

				return nil, errors.New("not to be read")
			}

			code := runDeriveIn(t, e, []string{
				mode, "--git-dir", ".", "--compat-record", "api", "--breaking-group", "",
			}, &stdout, &stderr)

			want := "stele derive " + mode + ": --compat-record needs a --breaking-group: " +
				"a break it measures prints under that heading\n"
			if code != command.ExitUsage || stderr.String() != want || stdout.Len() != 0 {
				t.Errorf("derive %s = %d, %q; want %d and %q", mode, code, stderr.String(), command.ExitUsage, want)
			}
		})
	}

	t.Run("without a record no heading is needed", func(t *testing.T) {
		t.Parallel()

		if got := runNotes(t, releaseHistory(), "--breaking-group", ""); got.code != command.ExitOK {
			t.Errorf("derive notes = %d (stderr: %s)", got.code, got.stderr)
		}
	})
}

// brokenRecords is a history holding one changed record, one of whose
// reads fails.
type brokenRecords struct {
	*stubHistory

	fails string
}

func (b *brokenRecords) PathsBetween(_ context.Context, from, to string, _ ...string) ([]string, error) {
	return []string{"api/a.txt"}, b.read(from + ".." + to)
}

//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (b *brokenRecords) FileAt(_ context.Context, rev, path string) ([]byte, bool, error) {
	return []byte("one\n"), true, b.read(rev + ":" + path)
}

func (b *brokenRecords) read(what string) error {
	if what == b.fails {
		return errors.New("git cannot read " + what)
	}

	return nil
}

// A record that cannot be read is not a record that lost nothing: the
// run refuses with git's own words and derives no version.
func TestDeriveRefusesAnUnreadableRecord(t *testing.T) {
	t.Parallel()

	for _, fails := range []string{"..v1.0.0", "v1.0.0..HEAD", "v1.0.0:api/a.txt", "HEAD:api/a.txt"} {
		t.Run(fails, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			e := newDeriveTestEnv(t)
			withHistory(e, &brokenRecords{stubHistory: releaseHistory(), fails: fails}, nil)

			code := runDeriveIn(t, e, []string{"version", "--git-dir", ".", "--compat-record", "api"}, &stdout, &stderr)
			if want := "git cannot read " + fails + "\n"; code != command.ExitRefused || stderr.String() != want {
				t.Errorf("derive version = %d, %q; want %d and %q", code, stderr.String(), command.ExitRefused, want)
			}

			if lines := strings.Split(stdout.String(), "\n"); slices.ContainsFunc(lines, func(l string) bool {
				return strings.Contains(l, "=")
			}) {
				t.Errorf("a refused run reported %q", stdout.String())
			}
		})
	}
}
