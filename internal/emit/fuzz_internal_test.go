// Fuzz target for the enrichment's row reader (#510): the file is
// whatever the tree holds at the declared path, and the keys and tables
// are the caller's. The seed is the canon's own pin file.

package emit

import (
	"testing"

	"github.com/monumental-archive/stele/internal/testfile"
)

func FuzzRowClaims(f *testing.F) {
	pins := testfile.Read(f, "../assert/testdata/pins/pgrx-base-images.toml.txt")

	f.Add("pgrx-base-images", "18", "build", pins)
	f.Add("", "glibc", "floor", pins)
	f.Add("", "14", "smoke", pins)

	f.Fuzz(func(_ *testing.T, file, key, table string, content []byte) {
		source := &Source{
			Name: "pgrx-base", Tree: TreePolicy, Path: "docker/pgrx-base-images.toml",
			Rows: &Rows{File: file, Keys: []string{key}, Tables: []string{table}, Prefix: "docker://"},
		}

		if _, err := rowClaims(source, "https://example.com/pins", content); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
