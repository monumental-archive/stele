// Fuzz targets for the trust boundary's foreign-byte parsers (#38): the
// Sigstore trusted root, attestation bundles and tag signatures are the
// bytes a hostile or broken producer hands the verifier, and a panic
// inside the crypto layer's decoders is a denial of judgment. Seeds are
// real org artifacts (testdata/SOURCE.md), never invented shapes.

package trust_test

import (
	"regexp"
	"testing"

	"github.com/monumental-archive/stele/internal/testfile"
	"github.com/monumental-archive/stele/internal/trust"
)

func FuzzLoadRoot(f *testing.F) {
	f.Add(testfile.Read(f, "testdata/trusted-root-seed.json"))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not json`))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := trust.LoadRoot(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzLoadBundle(f *testing.F) {
	f.Add(testfile.Read(f, "testdata/bundle-seed.jsonl"))
	f.Add([]byte(`{"mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.3"}`))
	f.Add([]byte(`[]`))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := trust.LoadBundle(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzPeekStatement(f *testing.F) {
	f.Add(testfile.Read(f, "testdata/bundle-seed.jsonl"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := trust.PeekStatement(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

// FuzzVerifyTag varies the tag, its signature and the floor. Who may
// sign is the policy's to say, so the identity is the recorded tag's.
func FuzzVerifyTag(f *testing.F) {
	trusted, err := trust.LoadRoot(testfile.Read(f, "testdata/trusted-root-seed.json"))
	if err != nil {
		f.Fatal(err)
	}

	verifier, err := trust.NewVerifier(trusted)
	if err != nil {
		f.Fatal(err)
	}

	id := trust.TagIdentity{
		SANPattern: regexp.MustCompile(`^https://github\.com/monumental-archive/\.github/`),
		Issuer:     "https://token.actions.githubusercontent.com",
	}

	payload := testfile.Read(f, "testdata/tag-v0.32.0.payload")
	signature := testfile.Read(f, "testdata/tag-v0.32.0.pem")
	f.Add(payload, signature, string(trust.TagFloorCertificateTransparency))
	f.Add(payload, signature, string(trust.TagFloorObserverTimestamp))

	f.Fuzz(func(t *testing.T, payload, signature []byte, floor string) {
		if _, err := verifier.VerifyTag(t.Context(), payload, signature, id, trust.TagFloor(floor)); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
