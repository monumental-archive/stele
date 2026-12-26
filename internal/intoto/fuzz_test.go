// Fuzz target for the statement reader: every attestation this tool
// judges was written by somebody else's build. The seed is a statement
// one of them made.

package intoto_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/intoto"
	"github.com/monumental-archive/stele/internal/testfile"
)

func FuzzIntotoParse(f *testing.F) {
	f.Add(testfile.Read(f, recorded))

	f.Fuzz(func(_ *testing.T, data []byte) {
		stmt, err := intoto.Parse(data)
		if err != nil {
			return // a refusal is an answer; only a panic is a finding
		}

		if err := stmt.Validate(); err != nil {
			return
		}
	})
}
