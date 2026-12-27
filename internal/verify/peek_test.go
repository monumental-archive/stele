package verify_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/verify"
)

// TestPeekBundleNeedsNoTrustedRoot: a real stored bundle says what it is
// about through an adapter that could verify nothing.
func TestPeekBundleNeedsNoTrustedRoot(t *testing.T) {
	t.Parallel()

	bundle := verify.StoredBundle{URI: "u", Bundle: recordedProvenance(t)}

	got, err := verify.PeekBundle(bundle, verify.TrustAdapter{})
	if err != nil {
		t.Fatal(err)
	}

	if !got.IsProvenance() || !slices.Equal(got.Digests(), []string{recordedDigest}) {
		t.Errorf("provenance %v over %q, want provenance over %s", got.IsProvenance(), got.Digests(), recordedDigest)
	}
}

// TestPeekBundle: what a statement claims to be, and the sha256 digests it
// names, whatever else it names; and a bundle that says neither.
func TestPeekBundle(t *testing.T) {
	t.Parallel()

	const statement = `{"_type": "https://in-toto.io/Statement/v1", "subject": [` +
		`{"name": "a", "digest": {"sha256": "aa"}}, {"name": "b", "digest": {"gitCommit": "bb"}}, ` +
		`{"digest": {"sha512": "x", "sha256": "cc"}}]`

	read := func(raw []byte) (*verify.PeekedBundle, error) {
		return verify.PeekBundle(verify.StoredBundle{URI: "u", Bundle: raw}, fakeBV{})
	}

	for body, provenance := range map[string]bool{
		statement + `, "predicateType": "https://slsa.dev/provenance/v1"}`:              true,
		statement + `, "predicateType": "https://in-toto.io/attestation/release/v0.2"}`: false,
		statement + `, "predicateType": "https://slsa.dev/verification_summary/v1"}`:    false,
		statement + `}`: false,
	} {
		got, err := read((&fakeBundle{Stmt: []byte(body)}).bytes(t))
		if err != nil {
			t.Fatal(err)
		}

		if got.IsProvenance() != provenance || !slices.Equal(got.Digests(), []string{"aa", "cc"}) {
			t.Errorf("%s: provenance %v over %q", body, got.IsProvenance(), got.Digests())
		}
	}

	for want, raw := range map[string][]byte{
		"unreadable bundle at u: jsonx: ":           []byte("{"),
		"unreadable bundle at u: unparsable bundle": (&fakeBundle{Broken: true}).bytes(t),
		"bundle payload is not a statement: ":       (&fakeBundle{Stmt: []byte(`[]`)}).bytes(t),
	} {
		if got, err := read(raw); got != nil || err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("PeekBundle = %+v, %v, want %q", got, err, want)
		}
	}
}
