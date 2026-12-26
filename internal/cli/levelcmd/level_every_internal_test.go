// The run that names no track, the branch it measures, and what a level
// says of the ones above it (stele#177).

package levelcmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/level"
	"github.com/monumental-archive/stele/internal/rootdir"
	"github.com/monumental-archive/stele/internal/trust"
)

// says is the lines of one track in what a run printed.
func says(stdout, prefix string) []string {
	var out []string

	for line := range strings.Lines(stdout) {
		if strings.HasPrefix(line, prefix) {
			out = append(out, strings.TrimSuffix(line, "\n"))
		}
	}

	return out
}

// signedWorkflow is a release whose signing workflow the forge serves,
// with what its one step runs.
type signedWorkflow struct {
	*unreadForge

	step string
}

//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (f *signedWorkflow) FileAt(context.Context, string, string, string, string) ([]byte, bool, error) {
	return []byte("jobs:\n  sign:\n    steps:\n      - run: " + f.step + "\n"), true, nil
}

// signedWorld is a world whose one release is built on a hosted runner
// and signed by a workflow that runs step.
func signedWorld(t *testing.T, step string) *levelEnv {
	t.Helper()

	f := unreadRelease(t, false)
	f.bundles = map[string][]jsonx.Raw{linuxDigest: {jsonx.Raw("linux")}, darwinDigest: {jsonx.Raw("darwin")}}

	proven := func(digest string) *trust.Verified {
		return &trust.Verified{
			SAN: dbSAN, Payload: []byte(provenanceFor(t, "sha256:"+digest)),
			Extensions: certificate.Extensions{
				BuildSignerURI:    "https://github.com/acme/signer/.github/workflows/sign.yml@refs/heads/main",
				BuildSignerDigest: strings.Repeat("b", 40),
				RunnerEnvironment: "github-hosted",
			},
		}
	}

	return levelWorld(t, &signedWorkflow{unreadForge: f, step: step}, nil).proves(scriptedMeasurer{
		proven: map[string]*trust.Verified{"linux": proven(linuxDigest), "darwin": proven(darwinDigest)},
	})
}

// TestLevelPrintsWhyARungDidNotHold: the requirement, how it failed, why,
// and the specification's sentence; and at the top of a track nothing.
func TestLevelPrintsWhyARungDidNotHold(t *testing.T) {
	t.Parallel()

	var sentence string

	for _, r := range level.RequirementsAt(level.TrackBuild, 3) {
		if r.ID == "build/unforgeable" {
			sentence = r.Text
		}
	}

	for _, tt := range []struct {
		name, step string
		want       []string
	}{
		{name: "the top rung", step: "sign", want: []string{
			"level: build acme/widget: BUILD SLSA_BUILD_LEVEL_3 [1:HELD 2:HELD 3:HELD]",
		}},
		{name: "refuted at three", step: `"${{ inputs.command }}"`, want: []string{
			"level: build acme/widget: BUILD SLSA_BUILD_LEVEL_2 [1:HELD 2:HELD 3:REFUTED]",
			"level: acme/widget: build/unforgeable: level 3 REFUTED: the workflow holding the signing capability" +
				" (github.com/acme/signer/.github/workflows/sign.yml@refs/heads/main at bbbbbbbbbbbb) executes" +
				" caller-controlled steps, so the signing material is reachable from tenant code" +
				" — the specification requires: " + sentence,
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := signedWorld(t, tt.step)

			got := clitest.RanIn(t.Context(), e.Env, e.over, []string{"level", "build", "--repo", "acme/widget"})
			_, judged, _ := strings.Cut(got.Stdout, "registry)\n")

			if got.Code != command.ExitOK || judged != strings.Join(tt.want, "\n")+"\nlevel: PASS\n" {
				t.Errorf("exit %d, said\n%s\nwant\n%s", got.Code, got.Stdout, strings.Join(tt.want, "\n"))
			}

			asJSON := clitest.RanIn(t.Context(), e.Env, e.over,
				[]string{"level", "build", "--repo", "acme/widget", "--json"})
			if strings.Contains(asJSON.Stderr, "the specification requires") {
				t.Errorf("a --json run repeats its document:\n%s", asJSON.Stderr)
			}
		})
	}
}

// TestLevelWithNoTrackJudgesEveryTrack: the three tracks in order, a
// document each with --json, and the exit of the worst.
func TestLevelWithNoTrackJudgesEveryTrack(t *testing.T) {
	t.Parallel()

	linked := clitest.NewSourceRepo(t)
	linked.Link(clitest.Policy, linked.Commit("feat: the first"))

	unlinked := gittest.New(t)
	unlinked.Commit("feat: the first")

	settled := func() gh.Forge {
		f := unreadRelease(t, false)
		f.released = time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)

		return f
	}

	for _, tt := range []struct {
		name  string
		forge gh.Forge
		repo  *gittest.Repo
		extra []string
		want  int
		says  []string
	}{
		{
			name: "every track judged", forge: settled(), repo: unlinked, want: command.ExitOK,
			says: []string{"PASS", "PASS", "PASS"},
		},
		{
			name: "one below a minimum and one unseen", forge: &levelForge{}, repo: unlinked,
			extra: []string{"--at-least", "source=1"}, want: command.ExitRefused,
			says: []string{"CANNOT_JUDGE", "FAIL", "CANNOT_JUDGE"},
		},
		{
			name: "two unseen", forge: &levelForge{}, repo: unlinked, want: command.ExitBlind,
			says: []string{"CANNOT_JUDGE", "PASS", "CANNOT_JUDGE"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := levelWorld(t, tt.forge, nil)
			e.fetches(t, tt.repo)

			args := append([]string{"level", "--repo", "acme/widget"}, tt.extra...)
			got := clitest.RanIn(t.Context(), e.Env, e.over, args)

			var tracks, verdicts []string

			for _, line := range says(got.Stdout, "level: ") {
				words := strings.Fields(line)

				switch {
				case len(words) == 2:
					verdicts = append(verdicts, words[1])
				case strings.Contains(line, " SLSA_") && strings.HasSuffix(line, "]"):
					tracks = append(tracks, words[1])
				}
			}

			if got.Code != tt.want || !slices.Equal(tracks, []string{"build", "source", "dependency"}) ||
				!slices.Equal(verdicts, tt.says) {
				t.Errorf("exit %d over %v with %v, want %d over the three with %v\n%s%s",
					got.Code, tracks, verdicts, tt.want, tt.says, got.Stdout, got.Stderr)
			}

			asJSON := clitest.RanIn(t.Context(), e.Env, e.over, append(args, "--json"))

			var sealed []string

			for line := range strings.Lines(asJSON.Stdout) {
				doc := clitest.DecodeReport(t, line)
				sealed = append(sealed, *doc.Target+" "+*doc.Verdict)
			}

			want := []string{"level build " + tt.says[0], "level source " + tt.says[1], "level dependency " + tt.says[2]}
			if asJSON.Code != tt.want || !slices.Equal(sealed, want) {
				t.Errorf("--json: exit %d with %q, want %d with %q", asJSON.Code, sealed, tt.want, want)
			}
		})
	}
}

// TestEveryTrackSaysAllOfItOrFails: each write a run makes is one it has
// to make.
func TestEveryTrackSaysAllOfItOrFails(t *testing.T) {
	t.Parallel()

	r := gittest.New(t)
	r.Commit("feat: the first")

	e := levelWorld(t, &levelForge{}, nil)
	e.fetches(t, r)

	e.sweep(t, []string{"level", "--repo", "acme/widget"})
}

// TestEveryTrackInterrupted: a run cut short states no level and judges
// no further track.
func TestEveryTrackInterrupted(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	r := gittest.New(t)
	r.Commit("feat: the first")

	e := levelWorld(t, &levelForge{}, nil)
	e.fetches(t, r)

	forges := 0
	e.NewForge = func() gh.Forge {
		forges++

		cancel()

		return &levelForge{}
	}

	got := clitest.RanIn(ctx, e.Env, e.over, []string{"level", "--repo", "acme/widget"})
	if got.Code != command.ExitBlind || strings.Contains(got.Stdout, "SLSA_") || forges != 1 ||
		got.Stderr != "stele: interrupted before the run could finish\n" {
		t.Errorf("%+v over %d track(s), want one, no level and the interrupt", got, forges)
	}
}

// trunk is a repository whose own branch is trunk, and which has no main.
func trunk(t *testing.T) *gittest.Repo {
	t.Helper()

	r := gittest.New(t)
	r.Commit("feat: the first")
	r.Git("branch", "-m", "main", "trunk")

	return r
}

// TestLevelMeasuresTheRemotesOwnBranch: with no --ref, the branch the
// remote's HEAD names, which no convention guesses.
func TestLevelMeasuresTheRemotesOwnBranch(t *testing.T) {
	t.Parallel()

	const noBranch = ": the remote's HEAD names no branch — name the one to measure with --ref\n"

	two := trunk(t)
	two.Git("branch", "release")

	detached := trunk(t)
	detached.Git("checkout", "-q", "--detach")

	for _, tt := range []struct {
		name string
		repo *gittest.Repo
		args []string
		// want is the source track's subject, "" for a refusal.
		want string
		says string
	}{
		{
			name: "its own", repo: two, args: []string{"source", "--repo", "acme/widget"},
			want: "acme/widget@refs/heads/trunk",
		},
		{
			name: "the one named", repo: two,
			args: []string{"source", "--repo", "acme/widget", "--ref", "refs/heads/release"},
			want: "acme/widget@refs/heads/release",
		},
		{
			name: "of every track", repo: two, args: []string{"--repo", "acme/widget"},
			want: "acme/widget@refs/heads/trunk",
		},
		{
			name: "none", repo: detached, args: []string{"source", "--repo", "acme/widget"},
			says: "stele level source" + noBranch,
		},
		{
			name: "none, of every track", repo: detached, args: []string{"--repo", "acme/widget"},
			says: "stele level" + noBranch,
		},
		{
			name: "none, and one named", repo: detached,
			args: []string{"source", "--repo", "acme/widget", "--ref", "refs/heads/trunk"},
			want: "acme/widget@refs/heads/trunk",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := levelWorld(t, &levelForge{}, nil)
			e.fetches(t, tt.repo)

			got := clitest.RanIn(t.Context(), e.Env, e.over, append([]string{"level"}, tt.args...))

			if tt.want == "" {
				if got.Code != command.ExitUsage || got.Stderr != tt.says || got.Stdout != "" {
					t.Errorf("%+v, want exit %d saying only %q", got, command.ExitUsage, tt.says)
				}

				return
			}

			if lines := says(got.Stdout, "level: source "+tt.want+": "); len(lines) != 1 ||
				strings.Contains(got.Stdout, "unreadable") {
				t.Errorf("exit %d, said\n%s\nwant the level of %s, its history read", got.Code, got.Stdout, tt.want)
			}
		})
	}
}

// TestLevelMeasuresTheRemotesOwnBranchInEachCell: two repositories of one board,
// each on the branch it calls its own.
func TestLevelMeasuresTheRemotesOwnBranchInEachCell(t *testing.T) {
	t.Parallel()

	gadget := gittest.New(t)
	gadget.Commit("feat: the first")

	e := levelWorld(t, &levelForge{repos: []string{"gadget", "widget"}}, nil)
	e.NewGitSession = clitest.GitRemotes(t, map[string]*gittest.Repo{"acme/widget": trunk(t), "acme/gadget": gadget})

	dir := t.TempDir()

	got := clitest.RanIn(t.Context(), e.Env, e.over, []string{"level", "--org", "acme", "--out-dir", dir})
	if got.Code != command.ExitOK {
		t.Fatalf("the board: %+v", got)
	}

	for repo, branch := range map[string]string{"widget": "trunk", "gadget": "main"} {
		raw, err := rootdir.ReadFile(dir, filepath.Join(repo, "source.report.json"))
		if err != nil {
			t.Fatal(err)
		}

		if got, want := *clitest.DecodeReport(t, string(raw)).Subject, "acme/"+repo+"@refs/heads/"+branch; got != want {
			t.Errorf("the cell is of %s, want %s", got, want)
		}
	}
}

// TestLevelMeasuresTheRemotesOwnBranchOrGoesOn: a repository that names no
// branch, as an empty one does, is one member's history unread. The run
// goes on, over a fold and over a board, and only a run that names that
// one repository is refused.
func TestLevelMeasuresTheRemotesOwnBranchOrGoesOn(t *testing.T) {
	t.Parallel()

	const unread = "level: acme/empty: history unreadable: the remote's HEAD names no branch" +
		" — name the one to measure with --ref"

	e := levelWorld(t, &levelForge{repos: []string{"empty", "widget"}}, nil)
	e.NewGitSession = clitest.GitRemotes(t, map[string]*gittest.Repo{
		"acme/widget": trunk(t), "acme/empty": gittest.New(t),
		// The organisation is no repository to ask for a branch.
		"acme/": gittest.New(t),
	})

	run := func(args ...string) clitest.Ran {
		return clitest.RanIn(t.Context(), e.Env, e.over, append([]string{"level"}, args...))
	}

	if got := run("source", "--org", "acme"); got.Code != command.ExitBlind || len(says(got.Stdout, unread)) != 1 {
		t.Errorf("the fold: %+v, want could-not-judge saying %q", got, unread)
	}

	dir := t.TempDir()

	if got := run("--org", "acme", "--out-dir", dir); got.Code != command.ExitOK || len(says(got.Stdout, unread)) != 1 {
		t.Errorf("the board: %+v, want it published, saying %q", got, unread)
	}

	for repo, want := range map[string]bool{"widget": true, "empty": false} {
		raw, err := rootdir.ReadFile(dir, filepath.Join(repo, "source.shield.json"))
		if err != nil {
			t.Fatal(err)
		}

		if cell, err := level.DecodeShield(raw); err != nil || cell.Measured() != want {
			t.Errorf("%s's source cell = %+v, %v, want measured %v", repo, cell, err, want)
		}
	}

	alone := t.TempDir()

	got := run("--repo", "acme/empty", "--out-dir", alone)
	if want := "stele level: the remote's HEAD names no branch — name the one to measure with --ref\n"; got.Code !=
		command.ExitUsage || got.Stderr != want {
		t.Errorf("a board of the one repository: %+v, want exit %d saying %q", got, command.ExitUsage, want)
	}

	if left, err := os.ReadDir(alone); err != nil || len(left) != 0 {
		t.Errorf("the refused board published %v, %v", left, err)
	}
}

// TestAtLeastOverAPopulation: a repository that refutes the minimum is
// found, and beside one that could not be judged the population was still
// not covered.
func TestAtLeastOverAPopulation(t *testing.T) {
	t.Parallel()

	unlinked := trunk(t)

	for _, tt := range []struct {
		name  string
		repos map[string]*gittest.Repo
		want  int
		says  string
	}{
		{
			name: "every one judged", repos: map[string]*gittest.Repo{"acme/widget": unlinked, "acme/gadget": unlinked},
			want: command.ExitRefused, says: "FAIL",
		},
		{
			name: "one not judged", repos: map[string]*gittest.Repo{"acme/widget": unlinked},
			want: command.ExitBlind, says: "CANNOT_JUDGE",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := levelWorld(t, &levelForge{repos: []string{"gadget", "widget"}}, nil)
			e.NewGitSession = clitest.GitRemotes(t, tt.repos)

			got := clitest.RanIn(t.Context(), e.Env, e.over,
				[]string{"level", "source", "--org", "acme", "--at-least", "1", "--json"})

			doc := clitest.DecodeReport(t, got.Stdout)
			if got.Code != tt.want || *doc.Verdict != tt.says || len(doc.Findings) != 1 ||
				doc.Findings[0].Assertion != "at-least" {
				t.Errorf("exit %d, %s with %+v, want %d, %s with the one at-least finding",
					got.Code, *doc.Verdict, doc.Findings, tt.want, tt.says)
			}
		})
	}
}

// TestARemoteThatCannotBeAskedIsNoUsageError: a repository nobody could
// fetch has not said it has no branch.
func TestARemoteThatCannotBeAskedIsNoUsageError(t *testing.T) {
	t.Parallel()

	e := levelWorld(t, &levelForge{}, nil)

	got := clitest.RanIn(t.Context(), e.Env, e.over, []string{"level", "source", "--repo", "acme/widget"})
	if got.Code != command.ExitBlind || len(says(got.Stdout, "level: acme/widget: history unreadable: ")) != 1 ||
		len(says(got.Stdout, "level: source acme/widget: ")) != 1 {
		t.Errorf("%+v, want could-not-judge, the fetch's own words and a level", got)
	}
}

// TestAtLeastHoldsTheTrackItNames: a minimum for one track asks nothing
// of another, one for all asks each, and two of one track ask the higher.
func TestAtLeastHoldsTheTrackItNames(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		flags []string
		want  string
	}{
		{nil, "[  ]"},
		{[]string{"2"}, "[at least SLSA_BUILD_LEVEL_2 at least SLSA_SOURCE_LEVEL_2 at least SLSA_DEPENDENCY_LEVEL_2]"},
		{[]string{"build=3", "build=1"}, "[at least SLSA_BUILD_LEVEL_3  ]"},
		{[]string{"1", "source=4"}, "[at least SLSA_BUILD_LEVEL_1" +
			" at least SLSA_SOURCE_LEVEL_4 at least SLSA_DEPENDENCY_LEVEL_1]"},
	} {
		t.Run(strings.Join(tt.flags, " "), func(t *testing.T) {
			t.Parallel()

			r := gittest.New(t)
			r.Commit("feat: the first")

			e := levelWorld(t, &levelForge{}, nil)
			e.fetches(t, r)

			args := []string{"level", "--repo", "acme/widget", "--json"}
			for _, f := range tt.flags {
				args = append(args, "--at-least", f)
			}

			var asked []string

			for line := range strings.Lines(clitest.RanIn(t.Context(), e.Env, e.over, args).Stdout) {
				value := ""

				for _, f := range clitest.DecodeReport(t, line).Facts {
					if f.Name == "atLeast" {
						value = f.Value
					}
				}

				asked = append(asked, value)
			}

			if got := fmt.Sprint(asked); got != tt.want {
				t.Errorf("asked %s, want %s", got, tt.want)
			}
		})
	}
}

// FuzzMinimums: whatever --at-least is given, it is refused or every
// level it holds a track to is one the track has.
func FuzzMinimums(f *testing.F) {
	for _, seed := range []string{"3", "build=3", "source=4", "source=5", "=", "build=", "-1", "+2", "platform=1"} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, value string) {
		m := newMinimums(level.Tracks()...)

		err := m.set(value)
		if err == nil && !m.asked() {
			t.Errorf("%q was taken and asks nothing", value)
		}

		for track, n := range m.levels {
			if n < 1 || n > track.Top() {
				t.Errorf("%q holds %s to level %d", value, track.Key(), n)
			}
		}
	})
}
