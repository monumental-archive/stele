// Fuzz target for the policy loader (#38): the committed policy is
// reviewed data, but the loader is a foreign-byte parser all the same —
// a stranger runs this binary against a policy stele's authors never
// saw, and validation must refuse malformed input with an error, never
// a panic. Seeded with the first conforming org's real policy: its two
// files of the two-document era, as one.

package policyfile_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/testfile"
)

func FuzzLoad(f *testing.F) {
	f.Add(testfile.Read(f, "testdata/policy-seed.json"))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"surprise": true}`))
	f.Add([]byte(`{"evidence": {}}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{`))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := policyfile.Load(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
