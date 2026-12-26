package clitest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/monumental-archive/stele/internal/cli/command"
)

// Escaped is what a directory's own open says of a name that leaves it.
const Escaped = "path escapes from parent"

// WriteTree writes each file under dir, by its slash-separated path. It
// writes over nothing: a file already there refuses.
func WriteTree(tb testing.TB, dir string, files map[string]string) {
	tb.Helper()

	tree := fstest.MapFS{}
	for name, content := range files {
		tree[name] = &fstest.MapFile{Data: []byte(content)}
	}

	if err := os.CopyFS(dir, tree); err != nil {
		tb.Fatalf("%v", err)
	}
}

// LinkOut moves the file or directory at path out of its directory and
// leaves a symlink to it in its place: a reader that follows the link
// reads exactly what was there before.
func LinkOut(tb testing.TB, path string) {
	tb.Helper()

	outside := filepath.Join(tb.TempDir(), filepath.Base(path))
	if err := os.Rename(path, outside); err != nil {
		tb.Fatalf("%v", err)
	}

	if err := os.Symlink(outside, path); err != nil {
		tb.Fatalf("%v", err)
	}
}

// StaysInside holds that a command reads a directory a flag named inside
// itself. arrange lays out a run and names a file it reads there. The run
// passes over the file as it is; over the same file symlinked out of the
// directory it ends with code, saying want and that the path escapes.
func StaysInside(tb testing.TB, arrange func() (run func() Ran, file string), code int, want string) {
	tb.Helper()

	run, _ := arrange()
	//mutants:equivalent conditional_binary 19 != > no exit code is below it
	if got := run(); got.Code != command.ExitOK {
		tb.Fatalf("inside: %+v, want exit %d", got, command.ExitOK)
	}

	run, file := arrange()
	LinkOut(tb, file)

	got := run()
	// What a planner refuses by name it says in its document.
	said := got.Stdout + got.Stderr

	if got.Code != code || !strings.Contains(said, want) || !strings.Contains(said, Escaped) {
		tb.Errorf("linked out: %+v, want exit %d saying %q and %q", got, code, want, Escaped)
	}
}

// SignerCall is a workflow file whose one job calls uses.
func SignerCall(uses string) string {
	return "on: workflow_call\njobs:\n  sign:\n    uses: " + uses + "\n"
}
