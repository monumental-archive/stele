package rootdir_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/rootdir"
)

// TestReadFile: the bytes of a file inside the directory, and the two
// absences as one answer.
func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "in.json"), []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := rootdir.ReadFile(dir, "in.json")
	if err != nil || string(got) != "inside" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}

	for name, in := range map[string]string{"absent file": dir, "absent directory": filepath.Join(dir, "none")} {
		t.Run(name, func(t *testing.T) {
			_, err := rootdir.ReadFile(in, "gone.json")
			if !errors.Is(err, fs.ErrNotExist) || !strings.HasPrefix(err.Error(), "reading gone.json: ") {
				t.Errorf("err = %v, want the named file's absence", err)
			}
		})
	}
}

// TestReadFileStaysInside: neither a symlink nor ".." reaches a file
// outside the directory, though the file is there to be read.
func TestReadFileStaysInside(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "named")

	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(parent, "secret"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(filepath.Join(parent, "secret"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"link", "../secret"} {
		t.Run(name, func(t *testing.T) {
			_, err := rootdir.ReadFile(dir, name)
			if err == nil || !strings.Contains(err.Error(), "path escapes from parent") {
				t.Errorf("err = %v, want the escape refused", err)
			}
		})
	}
}
