// Fuzz target for the reader of osv-scanner's report (#510): the bytes
// are another tool's, over advisories other people wrote.

package osv_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/osv"
	"github.com/monumental-archive/stele/internal/testfile"
)

func FuzzReadReport(f *testing.F) {
	f.Add(testfile.Read(f, "testdata/report.json"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := osv.ReadReport(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
