package clitest_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/tbtest"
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
		!strings.Contains(got.Said[0], "file exists") {
		t.Errorf("writing over a file refused %+v, want one refusal at the call", got)
	}
}
