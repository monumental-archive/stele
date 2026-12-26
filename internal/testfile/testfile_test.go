package testfile_test

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/monumental-archive/stele/internal/tbtest"
	"github.com/monumental-archive/stele/internal/testfile"
)

// captures is a directory holding two files, a directory named as a
// third would be, and a file of another kind.
func captures(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()

	for name, content := range map[string]string{"b.json": "second", "a.json": "first", "notes.md": "prose"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.Mkdir(filepath.Join(dir, "c.jsonl"), 0o700); err != nil {
		t.Fatal(err)
	}

	return dir
}

func TestRead(t *testing.T) {
	t.Parallel()

	if got := testfile.Read(t, filepath.Join(captures(t), "a.json")); string(got) != "first" {
		t.Errorf("Read = %q, want %q", got, "first")
	}
}

// TestGlob: every file the pattern matches, in order, and no other.
func TestGlob(t *testing.T) {
	t.Parallel()

	dir := captures(t)

	for pattern, want := range map[string][][]byte{
		"a.json": {[]byte("first")},
		"*.json": {[]byte("first"), []byte("second")},
	} {
		if got := testfile.Glob(t, filepath.Join(dir, pattern)); !reflect.DeepEqual(got, want) {
			t.Errorf("Glob(%s) = %q, want %q", pattern, got, want)
		}
	}
}

// TestRefusals: each says which file or pattern it could not serve, once,
// and is reported where the test asked.
func TestRefusals(t *testing.T) {
	t.Parallel()

	dir := captures(t)

	for _, tt := range []struct {
		name string
		path string
		ask  func(tb testing.TB, path string)
		want string
	}{
		{
			name: "a file that is not there", path: "none.json",
			ask:  func(tb testing.TB, path string) { tb.Helper(); testfile.Read(tb, path) },
			want: "reading none.json: openat none.json: no such file or directory",
		},
		{
			name: "a match that cannot be read", path: "*.jsonl",
			ask:  func(tb testing.TB, path string) { tb.Helper(); testfile.Glob(tb, path) },
			want: "reading c.jsonl: read " + filepath.Join(dir, "c.jsonl") + ": is a directory",
		},
		{
			name: "a malformed pattern", path: "[",
			ask:  func(tb testing.TB, path string) { tb.Helper(); testfile.Glob(tb, path) },
			want: filepath.Join(dir, "[") + ": syntax error in pattern",
		},
		{
			name: "a pattern that matches nothing", path: "none-*.json",
			ask:  func(tb testing.TB, path string) { tb.Helper(); testfile.Glob(tb, path) },
			want: filepath.Join(dir, "none-*.json") + ": no file matches",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := tbtest.Refused(t, "", func(tb testing.TB) { tb.Helper(); tt.ask(tb, filepath.Join(dir, tt.path)) })
			if want := (tbtest.Refusal{Said: []string{tt.want}}); !reflect.DeepEqual(got, want) {
				t.Errorf("refused with %+v, want %+v", got, want)
			}
		})
	}
}
