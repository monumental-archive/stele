// Fuzz targets for the assert verb's readers of what somebody else wrote
// (#38, #510): a release's bundle assets, which are JSONL, and the class
// request a release workflow states. The bundle's seed is a real org
// artifact, a live bundle line, never an invented shape; the requests
// are the ones the package's own tests make. The debt file's target is
// internal/report's, with the parser (#147), and the policy's is
// internal/policyfile's, with the loader.

package assert

import (
	"testing"

	"github.com/monumental-archive/stele/internal/testfile"
)

func FuzzSubjectDigests(f *testing.F) {
	f.Add(testfile.Read(f, "testdata/bundle-line-seed.jsonl"))
	f.Add([]byte(`{"dsseEnvelope": {"payload": "e30="}}`))
	f.Add([]byte("\n\n"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := subjectDigests(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzParseClassRequest(f *testing.F) {
	for _, csv := range []string{
		"rust-crate",
		"rust-binary, oci-image, pgrx-extension, source-archive",
		"go-binary,go-binary",
		"",
		"  ",
		"go-binary,,rust-crate",
		"go-binary,",
		"go binary",
	} {
		f.Add(csv)
	}

	f.Fuzz(func(_ *testing.T, csv string) {
		if _, err := ParseClassRequest(csv); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
