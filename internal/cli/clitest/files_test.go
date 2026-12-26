package clitest_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/rootdir"
	"github.com/monumental-archive/stele/internal/tbtest"
	"github.com/monumental-archive/stele/internal/workflow"
)

func TestWriteTree(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clitest.WriteTree(t, dir, map[string]string{"a": "one", "nested/b": "two"})

	for name, want := range map[string]string{"a": "one", "nested/b": "two"} {
		if got := clitest.MustRead(t, filepath.Join(dir, name)); got != want {
			t.Errorf("%s holds %q, want %q", name, got, want)
		}
	}

	again := func(tb testing.TB) { tb.Helper(); clitest.WriteTree(tb, dir, map[string]string{"a": "three"}) }
	if got := tbtest.Refused(t, "", again); len(got.Said) != 1 || got.Blamed != "" ||
		!strings.HasPrefix(got.Said[0], "open ") {
		t.Errorf("writing over a file refused %+v, want one refusal at the call", got)
	}
}

// TestLinkOut: the name reads what it did, and the file is outside.
func TestLinkOut(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "a")
	clitest.WriteTree(t, dir, map[string]string{"a": "one"})
	clitest.LinkOut(t, path)

	if got, err := os.ReadFile(path); err != nil || string(got) != "one" {
		t.Errorf("through the link: %q, %v, want what was there", got, err)
	}

	if _, err := rootdir.ReadFile(dir, "a"); err == nil || !strings.Contains(err.Error(), clitest.Escaped) {
		t.Errorf("inside the directory: %v, want %q", err, clitest.Escaped)
	}
}

func TestLinkOutRefusals(t *testing.T) {
	t.Parallel()

	dir, full := t.TempDir(), t.TempDir()
	// Moved to where it already is, its name stays taken.
	clitest.WriteTree(t, dir, map[string]string{"a": "one"})

	for name, tt := range map[string]struct{ path, outside, want string }{
		"a file that is not there": {path: filepath.Join(dir, "gone"), outside: full, want: "rename "},
		"a name still taken":       {path: filepath.Join(dir, "a"), outside: dir, want: "symlink "},
	} {
		ask := func(tb testing.TB) { tb.Helper(); clitest.LinkOut(tb, tt.path) }
		if got := tbtest.Refused(t, tt.outside, ask); len(got.Said) != 1 || got.Blamed != "" ||
			!strings.HasPrefix(got.Said[0], tt.want) {
			t.Errorf("%s: refused %+v, want one refusal at the call saying %q", name, got, tt.want)
		}
	}
}

// TestStaysInside: a command passes by its answer over the file inside
// and over the file linked out, and each part of the second is held.
func TestStaysInside(t *testing.T) {
	t.Parallel()

	const want = "reading a"

	kept := clitest.Ran{Code: command.ExitRefused, Stdout: want, Stderr: ": " + clitest.Escaped}

	for _, tt := range []struct {
		name           string
		inside, linked clitest.Ran
		said           []string
	}{
		{name: "it refuses the link", linked: kept},
		{
			name: "it refuses the file inside", inside: kept, linked: kept,
			said: []string{"inside: {Code:1 Stdout:reading a Stderr:: path escapes from parent}, want exit 0"},
		},
		{
			name:   "it ends otherwise",
			linked: clitest.Ran{Code: command.ExitUsage, Stderr: want + clitest.Escaped},
			said: []string{"linked out: {Code:2 Stdout: Stderr:reading apath escapes from parent}, " +
				`want exit 1 saying "reading a" and "path escapes from parent"`},
		},
		{
			name:   "it passes, saying all of it",
			linked: clitest.Ran{Stderr: want + clitest.Escaped},
			said: []string{"linked out: {Code:0 Stdout: Stderr:reading apath escapes from parent}, " +
				`want exit 1 saying "reading a" and "path escapes from parent"`},
		},
		{
			name:   "it passes, and does not say what it read",
			linked: clitest.Ran{Stderr: clitest.Escaped},
			said: []string{"linked out: {Code:0 Stdout: Stderr:path escapes from parent}, " +
				`want exit 1 saying "reading a" and "path escapes from parent"`},
		},
		{
			name: "it passes for another reason", linked: clitest.Ran{Stderr: want},
			said: []string{"linked out: {Code:0 Stdout: Stderr:reading a}, " +
				`want exit 1 saying "reading a" and "path escapes from parent"`},
		},
		{
			name:   "it does not say what it read",
			linked: clitest.Ran{Code: command.ExitRefused, Stderr: clitest.Escaped},
			said: []string{"linked out: {Code:1 Stdout: Stderr:path escapes from parent}, " +
				`want exit 1 saying "reading a" and "path escapes from parent"`},
		},
		{
			name:   "it refuses for another reason",
			linked: clitest.Ran{Code: command.ExitRefused, Stderr: want},
			said: []string{"linked out: {Code:1 Stdout: Stderr:reading a}, " +
				`want exit 1 saying "reading a" and "path escapes from parent"`},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			arrange := func() (func() clitest.Ran, string) {
				file := filepath.Join(t.TempDir(), "a")
				clitest.WriteTree(t, filepath.Dir(file), map[string]string{"a": ""})

				return func() clitest.Ran {
					info, err := os.Lstat(file)
					if err != nil {
						t.Fatal(err)
					}

					if info.Mode().IsRegular() {
						return tt.inside
					}

					return tt.linked
				}, file
			}

			got := tbtest.Refused(t, t.TempDir(), func(tb testing.TB) {
				tb.Helper()
				clitest.StaysInside(tb, arrange, command.ExitRefused, want)
			})
			if !slices.Equal(got.Said, tt.said) || got.Blamed != "" {
				t.Errorf("StaysInside failed the test with %+v, want %q", got, tt.said)
			}
		})
	}
}

// TestSignerCall: the platform's own reader finds the call.
func TestSignerCall(t *testing.T) {
	t.Parallel()

	if got, want := clitest.SignerCall("x"), "on: workflow_call\njobs:\n  sign:\n    uses: x\n"; got != want {
		t.Errorf("SignerCall = %q, want %q", got, want)
	}

	const signer = "acme/signer/.github/workflows/sign.yml"

	pin := strings.Repeat("a", 40)
	files := []workflow.File{{Name: "publish.yml", Content: []byte(clitest.SignerCall(signer + "@" + pin))}}

	if got, err := workflow.PinnedCommit(files, signer, "the tree"); err != nil || got != pin {
		t.Errorf("PinnedCommit = %q, %v, want %q", got, err, pin)
	}
}
