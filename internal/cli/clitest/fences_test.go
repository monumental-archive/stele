package clitest_test

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/tbtest"
)

// TestFences: every block of that info string whole, and none of another
// that merely begins with it; a document without one refuses by name.
func TestFences(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "guide.md")
	clitest.WriteTree(t, dir, map[string]string{
		"guide.md": "# Guide\n\n```sh\none\n\ntwo\n```\n\n" +
			"```sh tagged\nno\n```\n\n```json a.b\n{}\n```\n\n```sh\nthree\n```\n",
	})

	for info, want := range map[string][]string{
		"sh": {"one\n\ntwo\n", "three\n"}, "sh tagged": {"no\n"}, "json a.b": {"{}\n"},
	} {
		if got := clitest.Fences(t, path, info); !slices.Equal(got, want) {
			t.Errorf("the %s fences are %q, want %q", info, got, want)
		}
	}

	// The info string is text and no pattern.
	ask := func(tb testing.TB) { tb.Helper(); clitest.Fences(tb, path, "json a?b") }
	if got := tbtest.Refused(t, "", ask); len(got.Said) != 1 || got.Said[0] != path+" holds no ```json a?b fence" {
		t.Errorf("a fence that is not there: %+v, want it named", got)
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
