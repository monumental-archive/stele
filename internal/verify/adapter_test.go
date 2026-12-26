package verify_test

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/testing/data"

	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// The othername bundle is a real cosign blob signature over a sha256
// digest, issued by the scaffolding CA — upstream's own material, and
// the only shipped bundle whose subject digest is the algorithm this
// adapter speaks.
const (
	othernameSAN    = "foo!oidc.local"
	othernameIssuer = "http://oidc.local:8080"
	othernameDigest = "bc103b4a84971ef6459b294a2b98568a2bfb72cded09d4acd1e16366a401f95b"
)

// The adapter serves the gating path, the published-artifact path and
// the measurement path.
var (
	_ verify.BundleVerifier   = verify.TrustAdapter{}
	_ verify.WorkflowVerifier = verify.TrustAdapter{}
	_ verify.Measurer         = verify.TrustAdapter{}
)

// TestLoadTrustAdapter drives the real constructor: a trusted root
// that parses builds the adapter, and one that does not refuses by
// name rather than handing back a verifier that trusts nothing.
func TestLoadTrustAdapter(t *testing.T) {
	t.Parallel()

	bv, err := verify.LoadTrustAdapter(upstreamRoot(t, "public-good.json"))
	if err != nil || bv.Verifier == nil {
		t.Fatalf("LoadTrustAdapter = %+v, %v, want an adapter over a verifier", bv, err)
	}

	if _, err := verify.LoadTrustAdapter([]byte("not json")); err == nil ||
		!strings.HasPrefix(err.Error(), "trusted root: trust: ") {
		t.Fatalf("LoadTrustAdapter(junk) = %v, want the trusted-root refusal", err)
	}
}

// TestTrustAdapterBlob proves the adapter end to end over real signed
// material: the blob bundle verifies against the CA that issued it,
// under the identity in its certificate and the digest in its
// message signature. Every hop is the production one.
func TestTrustAdapterBlob(t *testing.T) {
	t.Parallel()

	bv, err := verify.LoadTrustAdapter(upstreamRoot(t, "scaffolding.json"))
	if err != nil {
		t.Fatalf("LoadTrustAdapter = %v", err)
	}

	bundleJSON := upstreamBundle(t, "othername.sigstore.json")
	id := trust.Identity{SAN: othernameSAN, Issuer: othernameIssuer}

	verified, err := bv.Blob(bundleJSON, id, othernameDigest)
	if err != nil {
		t.Fatalf("Blob = %v", err)
	}

	if verified.SAN != othernameSAN {
		t.Errorf("SAN = %q, want %q", verified.SAN, othernameSAN)
	}

	if verified.Payload != nil {
		t.Errorf("Payload = %q — a blob signature covers the artifact, not a payload", verified.Payload)
	}

	// One digit of the digest changed: the same bundle, a different
	// artifact, and the adapter must refuse.
	other := "ac" + othernameDigest[2:]
	if _, err := bv.Blob(bundleJSON, id, other); err == nil || !strings.Contains(err.Error(), "blob") {
		t.Fatalf("Blob over a different digest = %v, want the refusal", err)
	}
}

// TestTrustAdapterRefusals walks the adapter's own guards: bytes that
// are not a bundle refuse at parse, under each of the three
// operations, so a caller can tell which read failed.
func TestTrustAdapterRefusals(t *testing.T) {
	t.Parallel()

	bv, err := verify.LoadTrustAdapter(upstreamRoot(t, "public-good.json"))
	if err != nil {
		t.Fatalf("LoadTrustAdapter = %v", err)
	}

	id := trust.Identity{SAN: othernameSAN, Issuer: othernameIssuer}
	junk := []byte("not a bundle")

	if _, err := bv.Attestation(junk, id, othernameDigest); err == nil ||
		!strings.Contains(err.Error(), "attestation") {
		t.Errorf("Attestation(junk) = %v, want the attestation refusal", err)
	}

	if _, err := bv.Blob(junk, id, othernameDigest); err == nil || !strings.Contains(err.Error(), "blob") {
		t.Errorf("Blob(junk) = %v, want the blob refusal", err)
	}

	if _, err := bv.Peek(junk); err == nil || !strings.Contains(err.Error(), "peek") {
		t.Errorf("Peek(junk) = %v, want the peek refusal", err)
	}

	// A real DSSE bundle whose statement names a different artifact:
	// the bundle parses, the verification refuses.
	dsseBundle := upstreamBundle(t, "dsse.sigstore.json")
	if _, err := bv.Attestation(dsseBundle, id, othernameDigest); err == nil ||
		!strings.Contains(err.Error(), "attestation") {
		t.Errorf("Attestation over a foreign subject = %v, want the refusal", err)
	}
}

// TestTrustAdapterWorkflow drives the published-artifact path the
// adapter serves only through verify.WorkflowVerifier: bytes that are
// not a bundle refuse at parse, and a real DSSE bundle someone else
// signed refuses under a workflow identity it does not carry. The
// accepting path runs end to end over the org's recorded attestation
// (verify base's own rows) and in trust's synthesized world.
func TestTrustAdapterWorkflow(t *testing.T) {
	t.Parallel()

	bv, err := verify.LoadTrustAdapter(upstreamRoot(t, "public-good.json"))
	if err != nil {
		t.Fatalf("LoadTrustAdapter = %v", err)
	}

	id, err := trust.NewWorkflowIdentity("https://github.com/acme/signer/.github/workflows/sign.yml",
		"https://token.actions.githubusercontent.com", "acme", "refs/heads/main", "github-hosted")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := bv.AttestationFromWorkflow([]byte("not a bundle"), &id, othernameDigest); err == nil ||
		!strings.Contains(err.Error(), "attestation: trust:") {
		t.Errorf("AttestationFromWorkflow(junk) = %v, want the parse refusal", err)
	}

	if _, err := bv.AttestationFromWorkflow(upstreamBundle(t, "dsse.sigstore.json"), &id,
		othernameDigest); err == nil || !strings.Contains(err.Error(), "attestation: trust:") {
		t.Errorf("AttestationFromWorkflow(someone else's bundle) = %v, want the refusal", err)
	}
}

// TestTrustAdapterMeasures is the measurement path over the same real
// material the gating path uses, and the difference between them is
// the whole point: Blob is TOLD an identity and checks the bundle
// against it; MeasureBlob is told nothing and REPORTS what it found.
//
// That is what lets a stranger point `stele level` at a repository and
// get an answer without first writing down whose signature to expect —
// and it is also why the measurement leg must still prove the
// signature cryptographically. A measurement that reported an identity
// it had not verified would be a level minted from an unsigned claim.
func TestTrustAdapterMeasures(t *testing.T) {
	t.Parallel()

	bv, err := verify.LoadTrustAdapter(upstreamRoot(t, "scaffolding.json"))
	if err != nil {
		t.Fatalf("LoadTrustAdapter = %v", err)
	}

	verified, err := bv.MeasureBlob(upstreamBundle(t, "othername.sigstore.json"), othernameDigest)
	if err != nil {
		t.Fatalf("MeasureBlob = %v", err)
	}

	// Nobody named this identity; the certificate did.
	if verified.SAN != othernameSAN {
		t.Errorf("MeasureBlob reported %q, want the signer the certificate names", verified.SAN)
	}

	// Asserting nothing is not the same as accepting anything. One
	// digit changed is a different artifact, and the measurement must
	// refuse rather than report a signer for bytes it did not cover.
	other := "ac" + othernameDigest[2:]
	if _, err := bv.MeasureBlob(upstreamBundle(t, "othername.sigstore.json"), other); err == nil ||
		!strings.HasPrefix(err.Error(), "measure: trust: ") {
		t.Error("MeasureBlob reported a signer for a digest the signature does not cover")
	}

	if _, err := bv.MeasureAttestation(upstreamBundle(t, "dsse.sigstore.json"), othernameDigest); err == nil ||
		!strings.HasPrefix(err.Error(), "measure: trust: ") {
		t.Error("MeasureAttestation reported a signer for a statement about another artifact")
	}

	// And the parse guard, on both legs, wearing the word that says a
	// measurement asked rather than a gate.
	for _, leg := range []struct {
		name string
		call func([]byte) error
	}{
		{"MeasureBlob", func(b []byte) error { _, err := bv.MeasureBlob(b, othernameDigest); return err }},
		{"MeasureAttestation", func(b []byte) error { _, err := bv.MeasureAttestation(b, othernameDigest); return err }},
	} {
		err := leg.call([]byte("not a bundle"))
		if err == nil || !strings.Contains(err.Error(), "measure") {
			t.Errorf("%s(junk) = %v, want the measurement refusal", leg.name, err)
		}
	}
}

// TestTrustAdapterPeek: the selection read returns the envelope's own
// payload without verifying anything, which is exactly why nothing
// read through it may inform a verdict.
func TestTrustAdapterPeek(t *testing.T) {
	t.Parallel()

	bv, err := verify.LoadTrustAdapter(upstreamRoot(t, "public-good.json"))
	if err != nil {
		t.Fatalf("LoadTrustAdapter = %v", err)
	}

	payload, err := bv.Peek(upstreamBundle(t, "dsse.sigstore.json"))
	if err != nil {
		t.Fatalf("Peek = %v", err)
	}

	if !strings.Contains(string(payload), `"predicateType"`) {
		t.Errorf("Peek = %q, want the statement body", payload)
	}
}

// TestOthernameDigestIsHex keeps the pinned digest honest: a constant
// that is not hex would make every assertion above vacuous.
func TestOthernameDigestIsHex(t *testing.T) {
	t.Parallel()

	if _, err := hex.DecodeString(othernameDigest); err != nil {
		t.Fatalf("the pinned digest is not hex: %v", err)
	}
}

// upstreamBundle marshals one of upstream's bundles back to JSON.
func upstreamBundle(t *testing.T, name string) []byte {
	t.Helper()

	out, err := data.Bundle(t, name).MarshalJSON()
	if err != nil {
		t.Fatalf("marshalling %s: %v", name, err)
	}

	return out
}

// upstreamRoot marshals one of upstream's trusted roots back to the
// JSON the verifier is built from.
func upstreamRoot(t *testing.T, name string) []byte {
	t.Helper()

	out, err := data.TrustedRoot(t, name).MarshalJSON()
	if err != nil {
		t.Fatalf("marshalling %s: %v", name, err)
	}

	return out
}

// recordedDigest is the image recordedProvenance is about.
const recordedDigest = "af094a76642c8a52b04952baa2796d3d8f65eb9cf5ac97def1bd1a7edaa5ab5d"

// recordedProvenance is one real attestation as the store holds it: the
// org's own (../cli/verifycmd/testdata/base-images/SOURCE.md).
func recordedProvenance(t *testing.T) jsonx.Raw {
	t.Helper()

	raw, err := os.ReadFile(
		"../cli/verifycmd/testdata/base-images/monumental-archive/attestations/" + recordedDigest + ".json",
	)
	if err != nil {
		t.Fatal(err)
	}

	stored, err := jsonx.DecodeForeign[[]jsonx.Raw](raw)
	if err != nil || len(*stored) != 1 {
		t.Fatalf("the capture holds %v, %v, want the one bundle", stored, err)
	}

	return (*stored)[0]
}

// TestTrustAdapterAttestation proves a recorded attestation on each of
// the three paths that take one: under the exact identity its
// certificate carries, under the workflow that signed it, and under
// none, which reports the identity.
func TestTrustAdapterAttestation(t *testing.T) {
	t.Parallel()

	const (
		workflow = "https://github.com/monumental-archive/signer/.github/workflows/sign.yml"
		issuer   = "https://token.actions.githubusercontent.com"
	)

	bundle, digest := recordedProvenance(t), recordedDigest

	bv, err := verify.LoadTrustAdapter(upstreamRoot(t, "public-good.json"))
	if err != nil {
		t.Fatalf("LoadTrustAdapter = %v", err)
	}

	measured, err := bv.MeasureAttestation(bundle, digest)
	if err != nil || !strings.HasPrefix(measured.SAN, workflow+"@") || len(measured.Payload) == 0 {
		t.Fatalf("MeasureAttestation = %+v, %v, want what %s signed", measured, err, workflow)
	}

	exact, err := bv.Attestation(bundle, trust.Identity{SAN: measured.SAN, Issuer: issuer}, digest)
	if err != nil || !bytes.Equal(exact.Payload, measured.Payload) {
		t.Errorf("Attestation = %+v, %v, want the same statement", exact, err)
	}

	id, err := trust.NewWorkflowIdentity(workflow, issuer, "monumental-archive", "refs/heads/main", "github-hosted")
	if err != nil {
		t.Fatal(err)
	}

	published, err := bv.AttestationFromWorkflow(bundle, &id, digest)
	if err != nil || !bytes.Equal(published.Payload, measured.Payload) {
		t.Errorf("AttestationFromWorkflow = %+v, %v, want the same statement", published, err)
	}

	logged, err := bv.LoggedAt(exact)
	if err != nil || logged.IsZero() {
		t.Errorf("LoggedAt = %s, %v, want the log's instant", logged, err)
	}
}
