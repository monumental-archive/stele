// Fuzz target for the reader of npm's tree (#510): the bytes are
// another tool's, over a lockfile other people's packages fill.

package npm_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/npm"
	"github.com/monumental-archive/stele/internal/testfile"
)

func FuzzNpmReadClosure(f *testing.F) {
	f.Add(testfile.Read(f, "testdata/checkout-seed.json"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := npm.ReadClosure(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
