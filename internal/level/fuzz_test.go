package level_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/level"
	"github.com/monumental-archive/stele/internal/testfile"
)

// FuzzDecodeShield reads a shield off a published board, which is a branch
// anybody with write access may have edited. The seeds are recorded cells,
// a released track's and a draft one's. The level is read back out of the
// message the shield carries.
func FuzzDecodeShield(f *testing.F) {
	for _, shield := range testfile.Glob(f, "testdata/shields/*.json") {
		f.Add(shield)
	}

	f.Fuzz(func(_ *testing.T, b []byte) {
		shield, err := level.DecodeShield(b)
		if err != nil {
			return // a refusal is an answer; only a panic is a finding
		}

		if _, ok := shield.Level(); !ok {
			return
		}
	})
}
