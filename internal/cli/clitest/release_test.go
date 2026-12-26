package clitest_test

import (
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/tbtest"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// TestReleaseWorldVerifies: the release is one the engine accepts, whole,
// from the manifests it writes.
func TestReleaseWorldVerifies(t *testing.T) {
	t.Parallel()

	w := clitest.NewReleaseWorld()
	manifests := w.Manifests(t)

	subjects, err := command.DigestManifest("the subjects", manifests.Subjects)
	if err != nil {
		t.Fatal(err)
	}

	sboms, err := command.DigestManifest("the SBOMs", manifests.SBOMs)
	if err != nil {
		t.Fatal(err)
	}

	app := verify.Subject{Name: "app.tar.gz", SHA256: w.AppSHA}
	sbom := verify.Subject{Name: "app.spdx.json", SHA256: w.SBOMSHA}

	if !slices.Equal(subjects, []verify.Subject{app, sbom}) || !slices.Equal(sboms, []verify.Subject{sbom}) {
		t.Fatalf("the manifests name %v and %v", subjects, sboms)
	}

	doc, err := policyfile.Load([]byte(clitest.Policy))
	if err != nil {
		t.Fatal(err)
	}

	got, err := verify.Release(t.Context(), doc.Verify(),
		verify.Coords{Owner: "acme", Repo: "widget", Tag: clitest.ReleaseTag}, &verify.Published{
			Commit: clitest.ReleaseRev, Contents: verify.Contents{Subjects: subjects, Coverage: verify.CoverageExact},
			SBOMs: verify.SBOMs{Assets: sboms},
		},
		verify.Pins{Signer: clitest.SignerPin, Machinery: clitest.MachineryPin}, verify.NewStoreView(w.Store), w.BV, t.Logf)
	if err != nil || got.SourceRevision() != clitest.ReleaseRev {
		t.Fatalf("verify.Release = %+v, %v, want the release proved at %s", got, err, clitest.ReleaseRev)
	}
}

// TestReleaseWorldIsServed: the store answers for each digest with the
// bundles over it, and names where each is kept.
func TestReleaseWorldIsServed(t *testing.T) {
	t.Parallel()

	const (
		prov = `https://store.example/prov {"prepared": "provenance"}`
		dec  = `https://store.example/dec {"prepared": "decision"}`
	)

	w := clitest.NewReleaseWorld()

	for digest, want := range map[string][]string{w.AppSHA: {prov}, w.SBOMSHA: {prov, dec}, "unknown": nil} {
		held, err := w.Store.Bundles(t.Context(), "acme/widget", digest, verify.AbsenceMayPass)

		var got []string
		for _, b := range held {
			got = append(got, b.URI+" "+string(b.Bundle))
		}

		if err != nil || !slices.Equal(got, want) {
			t.Errorf("Bundles(%s) = %q, %v, want %q", digest, got, err, want)
		}
	}
}

// TestReleaseWorldNeedsSomewhereToWrite: a world whose manifests cannot
// be written fails the test that asked for them.
func TestReleaseWorldNeedsSomewhereToWrite(t *testing.T) {
	t.Parallel()

	w := clitest.NewReleaseWorld()

	got := tbtest.Refused(t, "", func(tb testing.TB) { tb.Helper(); w.Manifests(tb) })
	if len(got.Said) != 1 || got.Blamed != "" {
		t.Errorf("refused %+v, want one refusal at the call", got)
	}
}

// TestTruthfulBV: a bundle is proved under the identity that signed it,
// for a digest it covers, and is otherwise refused by name.
func TestTruthfulBV(t *testing.T) {
	t.Parallel()

	raw := []byte(`{"a": 1}`)
	bv := clitest.TruthfulBV{Issuer: "https://issuer.example", ByRaw: map[string]*clitest.Prepared{
		string(raw): {Raw: raw, SAN: "signer", Digests: map[string]bool{"d1": true}, Statement: []byte("stated")},
	}}
	signer := trust.Identity{SAN: "signer", Issuer: "https://issuer.example"}

	att, err := bv.Attestation(raw, signer, "d1")
	if err != nil || string(att.Payload) != "stated" || att.SAN != "signer" {
		t.Errorf("Attestation = %+v, %v", att, err)
	}

	if blob, berr := bv.Blob(raw, signer, "d1"); berr != nil || blob.Payload != nil || blob.SAN != "signer" {
		t.Errorf("Blob = %+v, %v, want the proof with no payload", blob, berr)
	}

	if peeked, perr := bv.Peek(raw); perr != nil || string(peeked) != "stated" {
		t.Errorf("Peek = %q, %v", peeked, perr)
	}

	if at, lerr := bv.LoggedAt(att); lerr == nil {
		t.Errorf("LoggedAt = %s, want no logged instant", at)
	}

	const (
		unknown = "no such bundle in this world"
		foreign = "the bundle was not signed under that identity"
	)

	if got, perr := bv.Peek([]byte("other")); got != nil || perr == nil || perr.Error() != unknown {
		t.Errorf("Peek = %q, %v, want %q", got, perr, unknown)
	}

	for name, tt := range map[string]struct {
		raw    string
		id     trust.Identity
		digest string
		want   string
	}{
		"a bundle it was not handed": {"other", signer, "d1", unknown},
		"another signer":             {string(raw), trust.Identity{SAN: "other", Issuer: signer.Issuer}, "d1", foreign},
		"another issuer":             {string(raw), trust.Identity{SAN: "signer", Issuer: "other"}, "d1", foreign},
		"another digest":             {string(raw), signer, "d2", "the bundle covers no such digest"},
	} {
		if got, err := bv.Attestation([]byte(tt.raw), tt.id, tt.digest); got != nil || err == nil || err.Error() != tt.want {
			t.Errorf("%s: Attestation = %+v, %v, want %q", name, got, err, tt.want)
		}

		if got, err := bv.Blob([]byte(tt.raw), tt.id, tt.digest); got != nil || err == nil || err.Error() != tt.want {
			t.Errorf("%s: Blob = %+v, %v, want %q", name, got, err, tt.want)
		}
	}
}
