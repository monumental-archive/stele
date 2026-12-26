package clitest_test

import (
	"os"
	"os/exec"
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/standin"
	"github.com/monumental-archive/stele/internal/tbtest"
)

// TestMain lets the binary serve as its own stand-in git
// (internal/standin).
func TestMain(m *testing.M) { os.Exit(standin.Main(m)) }

// TestGitStarts: each git the run starts is the real one and is
// counted, and PATH is as it was once the run is over.
func TestGitStarts(t *testing.T) {
	path, version := os.Getenv("PATH"), ""

	starts := clitest.GitStarts(t, func() {
		for range 2 {
			out, err := exec.CommandContext(t.Context(), "git", "--version").Output()
			if err != nil {
				t.Fatal(err)
			}

			version = string(out)
		}
	})

	if len(starts) != 2 || !slices.Equal(starts[0].Args, []string{"--version"}) {
		t.Errorf("GitStarts = %v, want the two", starts)
	}

	if len(version) < len("git version ") || version[:len("git version ")] != "git version " {
		t.Errorf("git said %q, want the real one's answer", version)
	}

	if got := os.Getenv("PATH"); got != path {
		t.Errorf("PATH = %q, want %q", got, path)
	}
}

// TestGitStartsRefuses: a run that started no git counted nothing, and a
// machine with none has none to stand in for.
func TestGitStartsRefuses(t *testing.T) {
	idle := func(tb testing.TB) { tb.Helper(); clitest.GitStarts(tb, func() {}) }

	if got := tbtest.Refused(t, t.TempDir(), idle); !slices.Equal(got.Said, []string{"no git was started"}) ||
		got.Blamed != "" {
		t.Errorf("refused %+v, want the empty count at the call", got)
	}

	t.Setenv("PATH", t.TempDir())

	if got := tbtest.Refused(t, t.TempDir(), idle); len(got.Said) != 1 || got.Blamed != "" ||
		got.Said[0] != `exec: "git": executable file not found in $PATH` {
		t.Errorf("refused %+v, want no git at the call", got)
	}
}
