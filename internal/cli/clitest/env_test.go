package clitest_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/tbtest"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// TestNewEnvReachesNothing: each way out an unscripted command could
// take refuses, and it is told none of the process's variables.
func TestNewEnvReachesNothing(t *testing.T) {
	t.Parallel()

	e := clitest.NewEnv(t)
	if path := e.Getenv("PATH"); path != "" {
		t.Errorf("the environment reads the process's PATH, %q", path)
	}

	if token := clitest.NoForge().Token; token != "" {
		t.Errorf("the forge client carries the token %q", token)
	}

	if url := e.NewGitSession(gitfetch.Want{}, nil).Remote("acme", "widget"); !strings.HasPrefix(url, "file:///") {
		t.Errorf("a repository is fetched from %q", url)
	}

	for name, reach := range map[string]func(ctx context.Context) error{
		"the forge": func(ctx context.Context) error {
			_, err := e.NewForge().ReleaseAssets(ctx, "acme", "widget", "v1.0.0")

			return err
		},
		"the store": func(ctx context.Context) error {
			_, err := e.NewStore(false).Bundles(ctx, "acme/widget", "", verify.AbsenceMayPass)

			return err
		},
		"a tag's digest": func(ctx context.Context) error {
			_, err := e.NewOCIReader().Resolve(ctx, "ghcr.io/acme/widget", "v1")

			return err
		},
		"an image's index": func(ctx context.Context) error {
			_, err := e.NewOCIReader().Index(ctx, "ghcr.io/acme/widget", "")

			return err
		},
		"the scanner": func(ctx context.Context) error {
			_, err := e.NewScanner().Scan(ctx, nil)

			return err
		},
		"the TUF instance": func(ctx context.Context) error {
			_, err := e.ResolveTrustedRoot(ctx, trust.RootPlan{Origin: trust.OriginTUF})

			return err
		},
		"an origin nobody declared": func(ctx context.Context) error {
			_, err := e.ResolveTrustedRoot(ctx, trust.RootPlan{Origin: "elsewhere"})

			return err
		},
	} {
		err := reach(t.Context())
		if !errors.Is(err, clitest.ErrNoNetwork) || !strings.Contains(err.Error(), "the gate does not reach the network") {
			t.Errorf("%s: %v, want %q", name, err, clitest.ErrNoNetwork)
		}
	}
}

// TestAWorldThatCannotBeBuilt: where the test can be given no directory,
// it is failed at its own line.
func TestAWorldThatCannotBeBuilt(t *testing.T) {
	t.Parallel()

	for name, ask := range map[string]func(tb testing.TB){
		"NewEnv":     func(tb testing.TB) { tb.Helper(); clitest.NewEnv(tb) },
		"GitRemotes": func(tb testing.TB) { tb.Helper(); clitest.GitRemotes(tb, nil) },
	} {
		if got := tbtest.Refused(t, "", ask); len(got.Said) != 1 || got.Blamed != "" {
			t.Errorf("%s refused %+v, want one refusal at the call", name, got)
		}
	}
}

// TestNewEnvReadsATrustedRootFile: a root that is a file is just a read.
func TestNewEnvReadsATrustedRootFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(path, []byte("the bytes"), command.OwnerRW); err != nil {
		t.Fatal(err)
	}

	got, err := clitest.NewEnv(t).ResolveTrustedRoot(t.Context(), trust.RootPlan{Origin: trust.OriginFile, File: path})
	if err != nil || string(got) != "the bytes" {
		t.Errorf("ResolveTrustedRoot = %q, %v", got, err)
	}
}

// TestGitRemotes: a repository the test built is fetched from where it
// is, and any other is a remote that is not there. The session wants and
// says what it was asked to.
func TestGitRemotes(t *testing.T) {
	t.Parallel()

	built := gittest.New(t)
	said := ""
	s := clitest.GitRemotes(t, map[string]*gittest.Repo{"acme/widget": built})(
		gitfetch.Want{Tags: true}, func(format string, _ ...any) { said = format },
	)

	if got := s.Remote("acme", "widget"); got != built.URL() {
		t.Errorf("Remote = %q, want %q", got, built.URL())
	}

	s.Log("heard")

	if !s.Want.Tags || said != "heard" {
		t.Errorf("the session wants %+v and logged %q", s.Want, said)
	}

	if _, err := s.Repo(t.Context(), "acme", "other"); err == nil {
		t.Error("a repository nobody built was fetched")
	}

	if err := s.Close(); err != nil {
		t.Error(err)
	}
}

// TestLeavesNothing: a run that clears up after itself is content, and
// one that leaves a file, or takes the whole directory, is not.
func TestLeavesNothing(t *testing.T) {
	made := func() string {
		f, err := os.CreateTemp(os.TempDir(), "fetch-*")
		if err != nil {
			t.Fatal(err)
		}

		if err := f.Close(); err != nil {
			t.Fatal(err)
		}

		return f.Name()
	}

	for name, tt := range map[string]struct {
		run  func()
		said string
	}{
		"clears up":           {run: func() { remove(t, made()) }},
		"leaves a file":       {run: func() { made() }, said: "the run left [- fetch-"},
		"takes the directory": {run: func() { remove(t, os.Getenv("TMPDIR")) }, said: "what the run left: open "},
	} {
		got := tbtest.Refused(t, t.TempDir(), func(tb testing.TB) { tb.Helper(); clitest.LeavesNothing(tb, tt.run) })
		if strings.Join(got.Said, "") != "" != (tt.said != "") || got.Blamed != "" ||
			!strings.HasPrefix(strings.Join(got.Said, ""), tt.said) {
			t.Errorf("%s: refused %+v, want %q at the call", name, got, tt.said)
		}
	}
}

func remove(t *testing.T, path string) {
	t.Helper()

	if err := os.RemoveAll(path); err != nil {
		t.Error(err)
	}
}

// TestSnapshotAt: the recording at a directory is read while the test
// runs and closed when it ends, and one that is not there fails the
// test that named it.
func TestSnapshotAt(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "acme"), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, "acme", "repos.json"), []byte(`[{"name": "widget"}]`), 0o600); err != nil {
		t.Fatal(err)
	}

	var s gh.Snapshot

	t.Run("open", func(t *testing.T) {
		s = clitest.SnapshotAt(t, dir)

		if _, err := s.FailedRuns(t.Context(), "acme", "widget", "v1"); errors.Is(err, os.ErrClosed) {
			t.Errorf("the recording is closed: %v", err)
		}
	})

	if _, err := s.FailedRuns(t.Context(), "acme", "widget", "v1"); !errors.Is(err, os.ErrClosed) {
		t.Errorf("a read after the test = %v, want the recording closed", err)
	}

	missing := filepath.Join(dir, "gone")

	got := tbtest.Refused(t, dir, func(tb testing.TB) { tb.Helper(); clitest.SnapshotAt(tb, missing) })
	want := "gh: snapshot: open " + missing + ": no such file or directory"

	if len(got.Said) != 1 || got.Said[0] != want || got.Blamed != "" {
		t.Errorf("refused %+v, want %q at the call", got, want)
	}
}

// echo is a command that writes each of its arguments to stdout, and
// fails where it was given none.
func echo(e *command.Env) *command.Node {
	return &command.Node{Name: "echo", Run: func(_ context.Context, args []string) error {
		if len(args) == 0 {
			return command.AsRefused(errors.New("nothing to say"))
		}

		return e.Lines(func(out *command.Latch) error {
			for _, arg := range args {
				out.Logf("%s", arg)
			}

			return nil
		})
	}}
}

// TestRunIn: a command is run by its own name, over streams of the run's
// own, and leaves the environment as it was.
func TestRunIn(t *testing.T) {
	t.Parallel()

	e := clitest.NewEnv(t)

	var stdout, stderr bytes.Buffer

	code := clitest.RunIn(t.Context(), e, echo, []string{"echo", "a", "b"}, &stdout, &stderr)
	if code != command.ExitOK || stdout.String() != "a\nb\n" || stderr.Len() != 0 {
		t.Errorf("RunIn = %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}

	if e.Stdout != io.Discard || e.Stderr != io.Discard {
		t.Error("the run left its streams in the environment")
	}

	want := clitest.Ran{Code: command.ExitUsage, Stderr: "stele: unknown  \"nope\" (echo)\n"}
	if got := clitest.RanIn(t.Context(), e, echo, []string{"nope"}); got != want {
		t.Errorf("RanIn = %+v, want %+v", got, want)
	}

	want = clitest.Ran{Code: command.ExitRefused, Stderr: "nothing to say\n"}
	if got := clitest.RanIn(t.Context(), e, echo, []string{"echo"}); got != want {
		t.Errorf("RanIn = %+v, want %+v", got, want)
	}

	want = clitest.Ran{Code: command.ExitOK, Stdout: "a\n"}
	if got := clitest.RanIn(t.Context(), e, echo, []string{"echo", "a"}); got != want {
		t.Errorf("RanIn = %+v, want %+v", got, want)
	}
}

// TestEnded: how a command fails over an error, and over none.
func TestEnded(t *testing.T) {
	t.Parallel()

	want := clitest.Ran{Code: command.ExitBlind, Stderr: "the words\n"}
	if got := clitest.Ended(t.Context(), command.AsBlind(errors.New("the words"))); got != want {
		t.Errorf("Ended = %+v, want %+v", got, want)
	}

	if got := clitest.Ended(t.Context(), nil); got != (clitest.Ran{}) {
		t.Errorf("Ended(nil) = %+v, want a command that ended well", got)
	}
}
