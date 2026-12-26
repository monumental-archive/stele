package clitest

import (
	"os"
	"os/exec"
	"testing"

	"github.com/monumental-archive/stele/internal/standin"
)

// GitStarts runs fn with the git on PATH replaced by a stand-in that
// passes each call on to the real one, and returns every call it was
// given. It sets PATH, so its test is not parallel, and that test's
// package needs the stand-in's TestMain.
func GitStarts(tb testing.TB, fn func()) []standin.Call {
	tb.Helper()

	git, err := exec.LookPath("git")
	if err != nil {
		tb.Fatalf("%v", err)
	}

	dir := standin.Plant(tb, "git", &standin.Spec{PassOn: git})
	path := os.Getenv("PATH")

	tb.Setenv("PATH", dir+string(os.PathListSeparator)+path)
	fn()
	tb.Setenv("PATH", path)

	starts := standin.Calls(tb, dir)
	if len(starts) == 0 {
		tb.Fatalf("no git was started")
	}

	return starts
}
