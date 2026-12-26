// The debt file is hand-edited text a human commits, so its parser
// meets bytes nobody validated (#38). The seed is the canon's own
// committed file — a real artifact, never an invented shape.

package report

import (
	"testing"

	"github.com/monumental-archive/stele/internal/testfile"
)

func FuzzParseDebt(f *testing.F) {
	f.Add(testfile.Read(f, "testdata/debt-seed.txt"))
	f.Add([]byte("# comment only\n"))
	f.Add([]byte("widget@v1.0.0(sbom)\n"))
	f.Add([]byte("malformed line\n"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := ParseDebt(data, "fuzz"); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
