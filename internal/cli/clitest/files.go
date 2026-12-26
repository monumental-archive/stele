package clitest

import (
	"os"
	"testing"
	"testing/fstest"
)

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
