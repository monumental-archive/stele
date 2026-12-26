// Fuzz target for the reader of cargo's metadata (#510): the graph is
// another tool's, and the root it is asked for is the caller's.

package cargo_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/cargo"
	"github.com/monumental-archive/stele/internal/testfile"
)

func FuzzCargoReadClosure(f *testing.F) {
	metadata := testfile.Read(f, "testdata/release-lab-seed.jsonl")

	f.Add(metadata, "lab-cli")
	f.Add(metadata, "lab-wasm")

	f.Fuzz(func(_ *testing.T, data []byte, root string) {
		if _, err := cargo.ReadClosure(data, root); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
