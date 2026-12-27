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
		"> ```sh", "> six > out", "> ```", "````sh", "```", "seven", "````", "~~~sh", "eight", "~~~",
		"```sh", "```js", "~~~ x", "~~~", "```", "",
	}, "\n")})

	for info, want := range map[string][]string{
		"sh": {
			"one\n\n  two\n", "three \\\n  four\n\n", "five\n", "six > out\n", "```\nseven\n", "eight\n",
			"```js\n~~~ x\n~~~\n",
		},
		"sh tagged": {"no\n"}, "json a.b": {"{}\n"},
	} {
		if got := clitest.Fences(t, path, info); !slices.Equal(got, want) {
			t.Errorf("the %s fences are %q, want %q", info, got, want)
		}
	}
}

// TestTagged: a tag alone and one with more after it, each with the rest,
// and no longer word that begins with the tag.
func TestTagged(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "guide.md")
	clitest.WriteTree(t, dir, map[string]string{"guide.md": strings.Join([]string{
		"```json part", "one", "```", "```json part  a b ", "two", "```", "```json part\tc", "three", "```",
		"```json partial", "no", "```", "```json", "no", "```", "```json whole x", "four", "```", "",
	}, "\n")})

	want := []clitest.Block{{Body: "one\n"}, {Rest: "a b", Body: "two\n"}, {Rest: "c", Body: "three\n"}}
	if got := clitest.Tagged(t, path, "json part"); !slices.Equal(got, want) {
		t.Errorf("the tagged blocks are %q, want %q", got, want)
	}

	// A tag that never stands alone is no fence of that whole info string.
	for _, read := range []func(tb testing.TB){
		func(tb testing.TB) { tb.Helper(); clitest.Fences(tb, path, "json whole") },
		func(tb testing.TB) { tb.Helper(); clitest.Tagged(tb, path, "json who") },
	} {
		if got := tbtest.Refused(t, "", read); len(got.Said) != 1 || got.Blamed != "" ||
			!strings.HasPrefix(got.Said[0], path+" holds no ```json who") {
			t.Errorf("refused %+v, want the fence named at the call", got)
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

// TestFence: a tag the document holds once is that block, and one it
// holds twice, or nowhere, is refused by name.
func TestFence(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "guide.md")
	clitest.WriteTree(t, dir, map[string]string{
		"guide.md": "```json once\n{}\n```\n\n```json twice\n1\n```\n\n```json twice\n2\n```\n",
	})

	if got := clitest.Fence(t, path, "json once"); got != "{}\n" {
		t.Errorf("the fence is %q, want %q", got, "{}\n")
	}

	for info, want := range map[string]string{
		"json twice": path + " holds 2 ```json twice fences, want one",
		"json never": path + " holds no ```json never fence",
	} {
		ask := func(tb testing.TB) { tb.Helper(); clitest.Fence(tb, path, info) }
		if got := tbtest.Refused(t, "", ask); !slices.Equal(got.Said, []string{want}) || got.Blamed != "" {
			t.Errorf("%s: refused %+v, want %q at the call", info, got, want)
		}
	}
}
