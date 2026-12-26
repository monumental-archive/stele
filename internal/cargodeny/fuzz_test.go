// Fuzz target for the reader of cargo-deny's stream (#510): the bytes
// are another tool's, piped in from a run this process did not make.

package cargodeny_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/cargodeny"
	"github.com/monumental-archive/stele/internal/testfile"
)

func FuzzCargodenyRead(f *testing.F) {
	f.Add(testfile.Read(f, fixture))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := cargodeny.Read(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
