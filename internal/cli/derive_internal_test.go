package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// stubHistory is the history a derive mode is handed. Every read can be made
// to fail independently, because a guard that fires only when git is
// unhappy is the least exercised code here.
type stubHistory struct {
	tags       []string
	allTags    []string
	commits    []string
	messages   map[string]string
	tagsErr    error
	allTagsErr error
	revsErr    error
	msgErr     error
	timeErr    error
	commitTime string
}

func (s *stubHistory) Tags(context.Context, string) ([]string, error) { return s.tags, s.tagsErr }

// AllTags answers the names-taken question. It defaults to the
// reachable set: a stub whose two answers differ is stating a
// maintenance branch, and every test that does not say so means the
// ordinary repository where they agree.
func (s *stubHistory) AllTags(context.Context) ([]string, error) {
	if s.allTagsErr != nil {
		return nil, s.allTagsErr
	}

	if s.allTags != nil {
		return s.allTags, nil
	}

	return s.tags, nil
}

func (s *stubHistory) Commits(_ context.Context, _, _ string, _ ...string) ([]string, error) {
	return s.commits, s.revsErr
}

// PathsBetween and FileAt answer for a repository that keeps no records:
// the rows that measure one read a real repository.
func (s *stubHistory) PathsBetween(context.Context, string, string, ...string) ([]string, error) {
	return nil, nil
}

//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (s *stubHistory) FileAt(context.Context, string, string) ([]byte, bool, error) {
	return nil, false, nil
}

func (s *stubHistory) CommitTime(context.Context, string) (string, error) {
	if s.timeErr != nil {
		return "", s.timeErr
	}

	return s.commitTime, nil
}

func (s *stubHistory) Message(_ context.Context, rev string) (string, error) {
	if s.msgErr != nil {
		return "", s.msgErr
	}

	return s.messages[rev], nil
}

// withHistory hands e a scripted history to derive from.
func withHistory(e *deriveEnv, h deriveHistory, err error) {
	e.openDeriveGit = func(context.Context, string) (deriveHistory, error) { return h, err }
}

// runDeriveIn runs `stele derive` in e.
func runDeriveIn(t *testing.T, e *deriveEnv, args []string, stdout, stderr io.Writer) int {
	t.Helper()

	return e.run(t.Context(), append([]string{verbDerive}, args...), stdout, stderr)
}

func TestDeriveCmdUsage(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{name: "no mode", want: "stele derive: a mode is required: "},
		{name: "unknown mode", args: []string{"nonsense"}, want: `stele derive: unknown mode "nonsense"`},
		{name: "no git dir", args: []string{"version"}, want: "stele derive version: --git-dir is required\n"},
		{
			name: "unknown flag", args: []string{"version", "--nope"},
			want: "stele derive version: flag provided but not defined: -nope\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			got := runDeriveIn(t, newDeriveTestEnv(t), tc.args, &stdout, &stderr)
			if got != command.ExitUsage || !strings.HasPrefix(stderr.String(), tc.want) {
				t.Errorf("derive(%v) = %d, %q; want %d and %q", tc.args, got, stderr.String(), command.ExitUsage, tc.want)
			}
		})
	}
}

// TestDeriveHelp holds what the verb says of itself: the synopsis of its
// modes, and the flags of each mode this file declares, whose defaults
// are conventions a caller that passes none relies on. A text changed on
// purpose is changed in its golden under testdata/derive-help too.
func TestDeriveHelp(t *testing.T) {
	t.Parallel()

	golden := func(name string) string {
		return readFile(t, filepath.Join("testdata", "derive-help", name+".golden"))
	}

	if got, want := deriveCommand(newDeriveTestEnv(t)).Synopsis(), golden("synopsis"); got != want {
		t.Errorf("synopsis =\n%s\nwant\n%s", got, want)
	}

	for _, mode := range []string{deriveVersion, deriveNotes, deriveBump, deriveReleasePlan, deriveCommit} {
		var stdout, stderr bytes.Buffer

		if code := runDeriveIn(t, newDeriveTestEnv(t), []string{mode, "-h"}, &stdout, &stderr); code != command.ExitOK {
			t.Fatalf("derive %s -h = %d, want %d (stderr: %s)", mode, code, command.ExitOK, stderr.String())
		}

		// The flag package indents with a tab, which no text file of this
		// tree holds.
		got := strings.ReplaceAll(stdout.String(), "\t", "    ")
		if want := golden(mode); got != want {
			t.Errorf("derive %s -h =\n%s\nwant\n%s", mode, got, want)
		}
	}
}

// TestVerbHelp holds what the other verbs say of themselves the same
// way: a synopsis, or one mode's flags, each in its golden under
// testdata/verb-help.
func TestVerbHelp(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		golden string
		says   func(t *testing.T) string
	}{
		{"assert", func(t *testing.T) string {
			t.Helper()

			return assertCommand(newAssertEnv(clitest.NewEnv(t))).Synopsis()
		}},
		{"verify", func(t *testing.T) string {
			t.Helper()

			return verifyCommand(newVerifyEnv(clitest.NewEnv(t))).Synopsis()
		}},
		{"emit-manifest", func(t *testing.T) string {
			t.Helper()

			return modeHelp(t, verbEmit, emitManifest)
		}},
		{"verify-repro", func(t *testing.T) string {
			t.Helper()

			return modeHelp(t, verbVerify, modeRepro)
		}},
	} {
		t.Run(tt.golden, func(t *testing.T) {
			t.Parallel()

			want := readFile(t, filepath.Join("testdata", "verb-help", tt.golden+".golden"))
			if got := tt.says(t); got != want {
				t.Errorf("help =\n%s\nwant\n%s", got, want)
			}
		})
	}
}

// modeHelp is what one mode prints of its flags, with the flag package's
// tabs as spaces: no text file of this tree holds one.
func modeHelp(t *testing.T, verb, mode string) string {
	t.Helper()

	var stdout, stderr bytes.Buffer

	if code := runTree(t, clitest.NewEnv(t), []string{verb, mode, "-h"}, &stdout, &stderr); code != command.ExitOK {
		t.Fatalf("%s %s -h = %d, want %d (stderr: %s)", verb, mode, code, command.ExitOK, stderr.String())
	}

	return strings.ReplaceAll(stdout.String(), "\t", "    ")
}

// rangeHistory keeps the range it was asked for.
type rangeHistory struct {
	*stubHistory

	asked []string
}

func (r *rangeHistory) Commits(ctx context.Context, from, to string, paths ...string) ([]string, error) {
	r.asked = append([]string{from, to}, paths...)

	return r.stubHistory.Commits(ctx, from, to, paths...)
}

// The range is what decides the version, so what git is asked for is
// held: from the base's tag, or from the beginning where nothing is
// released, to the ref, within the paths the component owns.
func TestDeriveAsksForTheRangeSinceTheBase(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		tags []string
		want []string
	}{
		{name: "since the base's tag", tags: []string{"v1.2.3"}, want: []string{"v1.2.3", "HEAD"}},
		{name: "from the beginning", want: []string{"", "HEAD"}},
		{
			name: "to a named ref, within paths", tags: []string{"v1.2.3"},
			args: []string{"--ref", "release/1.x", "--paths", "core, docs"},
			want: []string{"v1.2.3", "release/1.x", "core", "docs"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, hist := newDeriveTestEnv(t), &rangeHistory{stubHistory: &stubHistory{tags: tc.tags}}
			withHistory(e, hist, nil)

			var stdout, stderr bytes.Buffer

			args := append([]string{"version", "--git-dir", "."}, tc.args...)
			if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitOK {
				t.Fatalf("derive = %d, want %d (stderr: %s)", got, command.ExitOK, stderr.String())
			}

			if !slices.Equal(hist.asked, tc.want) {
				t.Errorf("the range asked for = %q, want %q", hist.asked, tc.want)
			}
		})
	}
}

// A date that cannot be read is no date: nothing stands in for it.
func TestDerivedDateRefuses(t *testing.T) {
	for _, tc := range []struct {
		name string
		hist *stubHistory
		want string
	}{
		{name: "git cannot say", hist: &stubHistory{timeErr: errors.New("git said no")}, want: "git said no"},
		{
			name: "what git says is no date", hist: &stubHistory{commitTime: "2026"},
			want: `derive: main reported no usable commit date ("2026"): `,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &derived{history: tc.hist, ref: "main"}

			got, err := d.date(t.Context())
			if got != "" || err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Errorf("date() = %q, %v; want no date and %q", got, err, tc.want)
			}
		})
	}
}

// Every way the derivation can refuse. Each is a state a real repository
// reaches, and a refusal that does not fire looks exactly like a clean
// derivation.
func TestDeriveRefusals(t *testing.T) {
	sentinel := errors.New("git said no")

	for _, tc := range []struct {
		name  string
		args  []string
		hist  deriveHistory
		open  error
		match string
	}{
		{
			name: "the repository cannot be opened",
			open: sentinel, match: "git said no",
		},
		{
			name: "listing tags fails",
			hist: &stubHistory{tagsErr: sentinel}, match: "git said no",
		},
		{
			name: "listing commits fails",
			hist: &stubHistory{revsErr: sentinel}, match: "git said no",
		},
		{
			name: "reading a message fails",
			hist: &stubHistory{commits: []string{"abc"}, msgErr: sentinel}, match: "git said no",
		},
		{
			name: "a commit type votes twice",
			args: []string{"--minor-types", "feat", "--silent-types", "feat"},
			hist: &stubHistory{}, match: "listed twice",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newDeriveTestEnv(t)
			withHistory(e, tc.hist, tc.open)

			var stdout, stderr bytes.Buffer

			args := append([]string{"version", "--git-dir", "."}, tc.args...)
			if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitRefused {
				t.Fatalf("derive = %d, want %d (stderr: %s)", got, command.ExitRefused, stderr.String())
			}

			if !strings.Contains(stderr.String(), tc.match) {
				t.Errorf("stderr = %q, want it to mention %q", stderr.String(), tc.match)
			}
		})
	}
}

func TestDeriveVersionReports(t *testing.T) {
	for _, tc := range []struct {
		name     string
		args     []string
		hist     *stubHistory
		want     []string
		unwanted []string
	}{
		{
			name: "a first release when nothing is tagged",
			hist: &stubHistory{
				commits:  []string{"a"},
				messages: map[string]string{"a": "feat: the first thing"},
			},
			want: []string{"no release in the \"v\" namespace", "version=0.1.0", "tag=v0.1.0", "release=true"},
		},
		{
			name: "a patch on an existing release",
			hist: &stubHistory{
				tags:     []string{"v1.2.3"},
				commits:  []string{"a"},
				messages: map[string]string{"a": "fix: repair it"},
			},
			want:     []string{"base 1.2.3", "bump=patch\n", "version=1.2.4", "tag=v1.2.4"},
			unwanted: []string{"not conventional"},
		},
		{
			name: "nothing to release",
			hist: &stubHistory{
				tags:     []string{"v1.2.3"},
				commits:  []string{"a"},
				messages: map[string]string{"a": "chore: tidy"},
			},
			want:     []string{"release=false", "nothing to release"},
			unwanted: []string{"version="},
		},
		// The 0.x rule reports both bumps: a reader told only the applied
		// one would conclude nothing broke.
		{
			name: "a break below 1.0.0 states what it absorbed",
			hist: &stubHistory{
				tags:     []string{"v0.4.2"},
				commits:  []string{"a"},
				messages: map[string]string{"a": "feat!: change the shape"},
			},
			want: []string{"bump=minor (requested major", "version=0.5.0"},
		},
		{
			name: "another component's namespace",
			args: []string{"--tag-prefix", "core-v"},
			hist: &stubHistory{
				tags:     []string{"v9.9.9", "core-v1.0.0"},
				commits:  []string{"a"},
				messages: map[string]string{"a": "feat: a thing"},
			},
			want: []string{"base 1.0.0", "version=1.1.0", "tag=core-v1.1.0"},
		},
		// Both kinds of silence are named rather than dropped.
		{
			name: "debris in the namespace is reported",
			hist: &stubHistory{
				tags:     []string{"v0.9-pre-import", "v1.0.0"},
				commits:  []string{"a"},
				messages: map[string]string{"a": "fix: repair it"},
			},
			want: []string{`skipped "v0.9-pre-import"`, "version=1.0.1"},
		},
		{
			name: "unconventional commits are counted",
			hist: &stubHistory{
				tags:    []string{"v1.0.0"},
				commits: []string{"a", "b"},
				messages: map[string]string{
					"a": "Merge branch 'main' into topic",
					"b": "fix: repair it",
				},
			},
			want: []string{"1 commit(s) in the range are not conventional", "version=1.0.1"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newDeriveTestEnv(t)
			withHistory(e, tc.hist, nil)

			var stdout, stderr bytes.Buffer

			args := append([]string{"version", "--git-dir", "."}, tc.args...)
			if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitOK {
				t.Fatalf("derive = %d, want %d (stderr: %s)", got, command.ExitOK, stderr.String())
			}

			for _, want := range tc.want {
				if !strings.Contains(stdout.String(), want) {
					t.Errorf("stdout = %q, want it to contain %q", stdout.String(), want)
				}
			}

			for _, unwanted := range tc.unwanted {
				if strings.Contains(stdout.String(), unwanted) {
					t.Errorf("stdout = %q, want it NOT to contain %q", stdout.String(), unwanted)
				}
			}
		})
	}
}

// A tool that fails to say what it derived must not report success.
func TestDeriveWriterFailure(t *testing.T) {
	e := newDeriveTestEnv(t)
	withHistory(e, &stubHistory{
		commits:  []string{"a"},
		messages: map[string]string{"a": "feat: the first thing"},
	}, nil)

	var stderr bytes.Buffer

	if got := runDeriveIn(
		t, e, []string{"version", "--git-dir", "."}, clitest.FailWriter{}, &stderr,
	); got != command.ExitIO {
		t.Errorf("derive = %d, want %d", got, command.ExitIO)
	}
}

// --release-as at the surface: the caller declares, the tool judges
// (stele#146). Every refusal is a row — a declaration accepted when it
// should refuse is a published version overwritten or a name minted
// twice, and both are discovered after the tag exists.
func TestDeriveVersionReleaseAs(t *testing.T) {
	for _, tc := range []struct {
		name  string
		args  []string
		hist  *stubHistory
		want  []string
		refus string
	}{
		{
			name: "a 1.0.0 no commit could reach",
			args: []string{"--release-as", "1.0.0"},
			hist: &stubHistory{
				tags:     []string{"v0.9.3"},
				commits:  []string{"a"},
				messages: map[string]string{"a": "fix: repair it"},
			},
			want: []string{
				"declared 1.0.0 over the derived base 0.9.3",
				"bump=major (declared; the range requested patch)",
				"declared=true", "version=1.0.0", "tag=v1.0.0", "release=true",
			},
		},
		{
			name: "a derived run says so too",
			hist: &stubHistory{
				tags:     []string{"v0.9.3"},
				commits:  []string{"a"},
				messages: map[string]string{"a": "fix: repair it"},
			},
			want: []string{"declared=false", "version=0.9.4"},
		},
		{
			name: "a range that voted for nothing still releases when declared",
			args: []string{"--release-as", "1.0.0"},
			hist: &stubHistory{
				tags:     []string{"v0.9.3"},
				commits:  []string{"a"},
				messages: map[string]string{"a": "chore: tidy"},
			},
			want: []string{"bump=major (declared; the range requested none)", "version=1.0.0"},
		},
		{
			name: "the namespace's own debris is named before the name is judged",
			args: []string{"--release-as", "2.0.0"},
			hist: &stubHistory{
				tags:     []string{"v1.0.0"},
				allTags:  []string{"v1.0.0", "v1.9-pre-import"},
				commits:  []string{"a"},
				messages: map[string]string{"a": "fix: repair it"},
			},
			want: []string{`skipped "v1.9-pre-import"`, "version=2.0.0"},
		},
		{
			name:  "a version that is not one",
			args:  []string{"--release-as", "1.0"},
			hist:  &stubHistory{tags: []string{"v0.9.3"}},
			refus: "--release-as \"1.0\"",
		},
		{
			name: "a walk backwards",
			args: []string{"--release-as", "0.9.0"},
			hist: &stubHistory{
				tags:     []string{"v0.9.3"},
				commits:  []string{"a"},
				messages: map[string]string{"a": "fix: repair it"},
			},
			refus: "not an increase over the derived base 0.9.3",
		},
		{
			// The maintenance branch: 2.0.0 is not reachable from this
			// ref, so it is above the base and still a name taken.
			name: "a name published on another line of history",
			args: []string{"--release-as", "2.0.0"},
			hist: &stubHistory{
				tags:     []string{"v1.4.2"},
				allTags:  []string{"v1.4.2", "v2.0.0"},
				commits:  []string{"a"},
				messages: map[string]string{"a": "fix: repair it"},
			},
			refus: "namespace already carries 2.0.0",
		},
		{
			name: "listing every tag fails",
			args: []string{"--release-as", "2.0.0"},
			hist: &stubHistory{
				tags:       []string{"v1.4.2"},
				allTagsErr: errors.New("git said no"),
				commits:    []string{"a"},
				messages:   map[string]string{"a": "fix: repair it"},
			},
			refus: "git said no",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newDeriveTestEnv(t)
			withHistory(e, tc.hist, nil)

			var stdout, stderr bytes.Buffer

			code := runDeriveIn(t, e, append([]string{"version", "--git-dir", "."}, tc.args...), &stdout, &stderr)

			if tc.refus != "" {
				if code != command.ExitRefused {
					t.Fatalf("derive = %d, want %d (stdout: %s)", code, command.ExitRefused, stdout.String())
				}

				if !strings.Contains(stderr.String(), tc.refus) {
					t.Fatalf("stderr = %q, want it to mention %q", stderr.String(), tc.refus)
				}

				return
			}

			if code != command.ExitOK {
				t.Fatalf("derive = %d, want %d (stderr: %s)", code, command.ExitOK, stderr.String())
			}

			for _, want := range tc.want {
				if !strings.Contains(stdout.String(), want) {
					t.Errorf("stdout = %q, want it to contain %q", stdout.String(), want)
				}
			}
		})
	}
}
