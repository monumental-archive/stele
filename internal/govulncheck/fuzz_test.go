// Fuzz target for the reader of govulncheck's stream (#510): the bytes
// are another tool's, piped in from a run this process did not make.

package govulncheck_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/govulncheck"
	"github.com/monumental-archive/stele/internal/testfile"
)

func FuzzGovulncheckRead(f *testing.F) {
	f.Add(testfile.Read(f, "testdata/pup-seed.jsonl"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := govulncheck.Read(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
