// Package testfile reads the files a test takes its inputs from: a
// recorded artifact, or a directory of them.
//
// Imported only by tests; nothing in the binary reaches it.
package testfile

import (
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/rootdir"
)

// Read returns the bytes of the file at path, and fails the test where
// it cannot be read.
func Read(tb testing.TB, path string) []byte {
	tb.Helper()

	b, err := rootdir.ReadFile(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		tb.Fatalf("%v", err)
	}

	return b
}

// Glob returns the bytes of every file pattern matches, in
// filepath.Glob's order, and fails the test where the pattern is
// malformed, where a file cannot be read, and where nothing matches: a
// directory of captures that has moved must not leave a test with no
// input.
func Glob(tb testing.TB, pattern string) [][]byte {
	tb.Helper()

	paths, err := filepath.Glob(pattern)
	if err != nil {
		tb.Fatalf("%s: %v", pattern, err)
	}

	if len(paths) == 0 {
		tb.Fatalf("%s: no file matches", pattern)
	}

	files := make([][]byte, len(paths))
	for i, path := range paths {
		files[i] = Read(tb, path)
	}

	return files
}
