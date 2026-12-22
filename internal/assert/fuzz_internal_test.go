// Fuzz target for the assert verb's foreign-byte reader (#38): bundle
// assets are JSONL somebody else wrote. The seed is a real org artifact,
// a live bundle line, never an invented shape. The debt file's target is
// internal/report's, with the parser (#147), and the policy's is
// internal/policyfile's, with the loader.

package assert

import (
	"os"
	"testing"
)

func fuzzSeed(f *testing.F, path string) {
	f.Helper()

	b, err := os.ReadFile(path) //nolint:gosec // fixed testdata paths, fuzz seeds
	if err != nil {
		f.Fatal(err)
	}

	f.Add(b)
}

func FuzzSubjectDigests(f *testing.F) {
	fuzzSeed(f, "testdata/bundle-line-seed.jsonl")
	f.Add([]byte(`{"dsseEnvelope": {"payload": "e30="}}`))
	f.Add([]byte("\n\n"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := subjectDigests(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
