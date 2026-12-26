package clitest_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/tbtest"
)

// TestFences: every block of that info string whole, wherever in the
// document it stands, and none of another that merely begins with it.
func TestFences(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "guide.md")
	clitest.WriteTree(t, dir, map[string]string{"guide.md": strings.Join([]string{
		"# Guide", "```sh", "one", "", "  two", "```", "```sh tagged", "no", "```", "```json a.b", "{}", "```",
		"- An item:", "", "  ```sh", "  three \\", "    four", "", "  ```", "10. ```sh", "    five", "    ```",
		"> ```sh", "> six > out", "> ```", "````sh", "```", "seven", "````", "~~~sh", "eight", "~~~", "",
	}, "\n")})

	for info, want := range map[string][]string{
		"sh": {
			"one\n\n  two\n", "three \\\n  four\n\n", "five\n", "six > out\n", "```\nseven\n", "eight\n",
		},
		"sh tagged": {"no\n"}, "json a.b": {"{}\n"},
	} {
		if got := clitest.Fences(t, path, info); !slices.Equal(got, want) {
			t.Errorf("the %s fences are %q, want %q", info, got, want)
		}
	}
}

// TestFencesRefusals: a fence that is not there, and one that never ends.
func TestFencesRefusals(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct{ name, doc, want string }{
		{name: "absent", doc: "```json a.b\n{}\n```\n", want: " holds no ```json a?b fence"},
		{name: "never ends", doc: "  ```json a?b\n{}\n", want: " holds a ```json a?b block that never ends"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			path := filepath.Join(dir, "guide.md")
			clitest.WriteTree(t, dir, map[string]string{"guide.md": tt.doc})

			ask := func(tb testing.TB) { tb.Helper(); clitest.Fences(tb, path, "json a?b") }
			if got := tbtest.Refused(t, "", ask); len(got.Said) != 1 || got.Blamed != "" || got.Said[0] != path+tt.want {
				t.Errorf("refused %+v, want %q at the call", got, path+tt.want)
			}
		})
	}
}
