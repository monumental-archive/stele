package clitest_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/tbtest"
)

// TestNewInputs: a run's files, each what the run takes it for.
func TestNewInputs(t *testing.T) {
	t.Parallel()

	px := clitest.NewInputs(t)

	subjects, err := command.DigestManifest("the subjects", px.Subjects)
	if err != nil || len(subjects) != 1 || subjects[0].Name != "app.tar.gz" || subjects[0].SHA256 != clitest.SubjectSHA {
		t.Errorf("the subjects = %+v, %v, want the one", subjects, err)
	}

	if clitest.MustRead(t, px.Policy) != clitest.Policy || clitest.MustRead(t, px.Root) == "" {
		t.Errorf("the policy or the root is not what a run reads")
	}
}

// TestPlace: the file is written where the test said, in directories
// made for it, and a place that cannot be is refused in the test that
// asked.
func TestPlace(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "a", "b", "file")

	if got := clitest.Place(t, path, "one\n"); got != path || clitest.MustRead(t, path) != "one\n" {
		t.Errorf("Place = %q, holding %q", got, clitest.MustRead(t, path))
	}

	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != command.OwnerRW {
		t.Errorf("Place wrote %v, %v, want it the owner's alone", info, err)
	}

	for name, at := range map[string]struct{ path, want string }{
		"under a file":   {filepath.Join(path, "c", "d"), "mkdir "},
		"on a directory": {filepath.Join(dir, "a"), "open "},
	} {
		got := tbtest.Refused(t, "", func(tb testing.TB) { tb.Helper(); clitest.Place(tb, at.path, "") })
		if len(got.Said) != 1 || !strings.HasPrefix(got.Said[0], at.want) || got.Blamed != "" {
			t.Errorf("%s: refused %+v, want %q at the call", name, got, at.want)
		}
	}
}
