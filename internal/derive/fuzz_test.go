// Fuzz target for the tag reader (#510): a repository adopting this tool
// brings whatever its tags were before, and the namespace they are read
// in is the caller's. The seeds are the tags the package's own tests
// read, several of them from real repositories.

package derive_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/derive"
)

func FuzzParseTag(f *testing.F) {
	for _, tag := range []string{
		"v1.2.3",
		"v1.0.0-rc.1",
		"v1.0.0+exp.sha.5114f8",
		"1.2.3",
		"V1.2.3",
		"v",
		"v1.2",
		"v01.2.3",
		"vlatest",
		"v0.9-pre-import",
		"edtf-cli-v1.0.0",
	} {
		f.Add(derive.DefaultTagPrefix, tag)
	}

	f.Add("edtf-core-v", "edtf-core-v1.0.0")

	f.Fuzz(func(_ *testing.T, prefix, tag string) {
		if _, err := derive.ParseTag(prefix, tag); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
