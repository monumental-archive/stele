// Fuzz target for the append half's hand-off reader (#510): the links
// arrive as files from another job, and their names are the order they
// are appended in. The note is one from this repository's own ledger,
// under the name the signing half gives it; the other names are the ones
// the package's own tests lay out.

package emit_test

import (
	"os"
	"testing"

	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/testfile"
)

// FuzzReadLinks reads a directory holding up to two files: the second is
// the first a sequence can refuse.
func FuzzReadLinks(f *testing.F) {
	note := testfile.Read(f, "../chain/testdata/note-1edb12c.json.published")

	for _, names := range [][2]string{
		{"0001-1edb12ca55f28e0fd242b016758dfb70c1f2afb9.json", ""},
		{"0001-" + rev2 + ".json", "0002-" + rev3 + ".json"},
		{"0001-" + rev2 + ".json", "0003-" + rev4 + ".json"},
		{"notes.txt", ""},
	} {
		f.Add(names[0], names[1], note)
	}

	f.Fuzz(func(t *testing.T, first, second string, note []byte) {
		dir := t.TempDir()

		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}

		for _, name := range []string{first, second} {
			_ = root.WriteFile(name, note, 0o600) //nolint:errcheck // a name no directory can hold is no file in it
		}

		if err := root.Close(); err != nil {
			t.Fatal(err)
		}

		if _, err := emit.ReadLinks(dir); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
