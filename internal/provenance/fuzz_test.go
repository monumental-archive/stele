// Fuzz target for the provenance reader: the predicate is what a build
// platform says about itself. The seed is one a real build attested.

package provenance_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/provenance"
)

func FuzzProvenanceParse(f *testing.F) {
	f.Add(recorded(f))

	f.Fuzz(func(_ *testing.T, data []byte) {
		pred, err := provenance.Parse(data)
		if err != nil {
			return // a refusal is an answer; only a panic is a finding
		}

		if err := pred.Validate(); err != nil {
			return
		}
	})
}
