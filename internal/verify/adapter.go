package verify

import (
	"fmt"
	"time"

	"github.com/monumental-archive/stele/internal/trust"
)

// digestAlg is what every digest the engine hands the adapter is.
const digestAlg = "sha256"

// TrustAdapter implements the engine's BundleVerifier over the trust
// package: bundle parsing plus the org verification stance.
type TrustAdapter struct {
	// Verifier is the trust package's own, for a proof BundleVerifier
	// has no method for: a release tag's signature.
	Verifier *trust.Verifier
}

// LoadTrustAdapter builds the cryptographic verifier from a trusted
// root.
func LoadTrustAdapter(rootJSON []byte) (TrustAdapter, error) {
	tr, err := trust.LoadRoot(rootJSON)
	if err != nil {
		return TrustAdapter{}, fmt.Errorf("trusted root: %w", err)
	}

	v, err := trust.NewVerifier(tr)
	//mutants:unreachable empty_block 16 {...} {} trust.NewVerifier's options are fixed, and it refuses only those
	if err != nil {
		return TrustAdapter{}, fmt.Errorf("verifier: %w", err)
	}

	return TrustAdapter{Verifier: v}, nil
}

// Attestation implements BundleVerifier.
func (a TrustAdapter) Attestation(bundleJSON []byte, id trust.Identity, sha256Hex string) (*trust.Verified, error) {
	b, err := trust.LoadBundle(bundleJSON)
	if err != nil {
		return nil, fmt.Errorf("attestation: %w", err)
	}

	v, err := a.Verifier.Verify(b, id, digestAlg, sha256Hex)
	if err != nil {
		return nil, fmt.Errorf("attestation: %w", err)
	}

	return v, nil
}

// AttestationFromWorkflow proves a DSSE bundle another run signed,
// under a workflow identity: the path a published base is verified
// on (stele#402), reached only through WorkflowVerifier.
func (a TrustAdapter) AttestationFromWorkflow(
	bundleJSON []byte, id *trust.WorkflowIdentity, sha256Hex string,
) (*trust.Verified, error) {
	b, err := trust.LoadBundle(bundleJSON)
	if err != nil {
		return nil, fmt.Errorf("attestation: %w", err)
	}

	v, err := a.Verifier.VerifyFromWorkflow(b, id, digestAlg, sha256Hex)
	if err != nil {
		return nil, fmt.Errorf("attestation: %w", err)
	}

	return v, nil
}

// LoggedAt is the transparency log's observed instant of a verified
// signing — trust.Verified's own reading, unrepeated.
func (TrustAdapter) LoggedAt(v *trust.Verified) (time.Time, error) { return v.LoggedAt() }

// Blob implements BundleVerifier.
func (a TrustAdapter) Blob(bundleJSON []byte, id trust.Identity, sha256Hex string) (*trust.Verified, error) {
	b, err := trust.LoadBundle(bundleJSON)
	if err != nil {
		return nil, fmt.Errorf("blob: %w", err)
	}

	v, err := a.Verifier.VerifyBlob(b, id, digestAlg, sha256Hex)
	if err != nil {
		return nil, fmt.Errorf("blob: %w", err)
	}

	return v, nil
}

// MeasureBlob proves a bundle and reports who signed, asserting no
// identity — the measurement path (measure.go), never
// a gate.
func (a TrustAdapter) MeasureBlob(bundleJSON []byte, sha256Hex string) (*trust.Verified, error) {
	b, err := trust.LoadBundle(bundleJSON)
	if err != nil {
		return nil, fmt.Errorf("measure: %w", err)
	}

	v, err := a.Verifier.MeasureBlob(b, digestAlg, sha256Hex)
	if err != nil {
		return nil, fmt.Errorf("measure: %w", err)
	}

	return v, nil
}

// MeasureAttestation proves a DSSE bundle and returns what it said,
// asserting no identity — the measurement path, never a gate.
func (a TrustAdapter) MeasureAttestation(bundleJSON []byte, sha256Hex string) (*trust.Verified, error) {
	b, err := trust.LoadBundle(bundleJSON)
	if err != nil {
		return nil, fmt.Errorf("measure: %w", err)
	}

	v, err := a.Verifier.MeasureAttestation(b, digestAlg, sha256Hex)
	if err != nil {
		return nil, fmt.Errorf("measure: %w", err)
	}

	return v, nil
}

// Peek implements BundleVerifier.
func (a TrustAdapter) Peek(bundleJSON []byte) ([]byte, error) {
	payload, err := trust.PeekStatement(bundleJSON)
	if err != nil {
		return nil, fmt.Errorf("peek: %w", err)
	}

	return payload, nil
}
