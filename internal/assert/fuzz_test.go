package assert_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/placeholder"
	"github.com/monumental-archive/stele/internal/policy"
)

// FuzzListedRelease: a release's files, their names and what the policy
// says of them are all somebody else's text. A refusal is an answer, and
// so is a release with every listed file accounted for once.
func FuzzListedRelease(f *testing.F) {
	const attestation = `{"verificationMaterial": {}, "dsseEnvelope": {"payloadType": "application/vnd.in-toto+json"}}`

	f.Add("app.tar.gz", []byte("bytes"), "SHASUMS256.txt", []byte("not one"), "app.*")
	f.Add("a.jsonl", []byte(attestation+"\n"+attestation), "sbom.json", []byte(`{"spdxVersion": "SPDX-2.3"}`), "*")
	f.Add("a.json", []byte(`{"payloadType": "t", "payload": "p", "signatures": []}`), "b", []byte{}, "[")

	f.Fuzz(func(t *testing.T, name string, content []byte, other string, otherContent []byte, entry string) {
		if name == other {
			t.Skip("a release lists a name once")
		}

		var claim placeholder.Release
		if err := claim.UnmarshalText([]byte(entry)); err != nil {
			t.Fatal(err)
		}

		forge := listing(map[string][]byte{name: content, other: otherContent}, name, other)
		view := assert.NewReleaseView(forge, "acme", "widget", "v1.0.0")

		all, err := assert.ListedRelease(t.Context(), view, nil)
		if err != nil {
			return
		}

		some, err := assert.ListedRelease(t.Context(), view, &policy.Build{Artifacts: []placeholder.Release{claim}})
		if err != nil {
			return
		}

		if got := len(some.Contents.Subjects) + some.Contents.Unjudged; got != len(all.Contents.Subjects) {
			t.Errorf("%d subject(s) and %d not judged of %d artifact(s)",
				len(some.Contents.Subjects), some.Contents.Unjudged, len(all.Contents.Subjects))
		}
	})
}
