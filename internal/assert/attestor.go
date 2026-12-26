package assert

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// StoreAttestor proves store-resident attestations through the same
// trust boundary the verify verb uses — the single-binary payoff: the
// walk asserting "this verifies" and the verifier deciding what
// verifying MEANS are one implementation.
type StoreAttestor struct {
	forge  gh.Forge
	bv     verify.BundleVerifier
	issuer string
}

// NewStoreAttestor reads forge's store and proves what it holds through
// bv, under issuer.
func NewStoreAttestor(forge gh.Forge, bv verify.BundleVerifier, issuer string) StoreAttestor {
	return StoreAttestor{forge: forge, bv: bv, issuer: issuer}
}

// Verify implements Attestor. A bundle counts only if it
// verifies under the identity AND was signed from an expected pin
// (when pins are given) AND carries the required predicate type.
func (a StoreAttestor) Verify(
	ctx context.Context, owner, repo, subjectDigest string, candidates []Candidate, predicateType string,
) error {
	hex := strings.TrimPrefix(subjectDigest, "sha256:")

	bundles, err := a.forge.Attestations(ctx, owner, repo, hex)
	if err != nil {
		return fmt.Errorf("store read: %w", err)
	}

	last := errNoAttestation

	for _, raw := range bundles {
		for i := range candidates {
			if last = a.counts(raw, &candidates[i], hex, predicateType); last == nil {
				return nil
			}
		}
	}

	return last
}

// counts reports whether one bundle counts for one candidate: nil, or
// why it does not.
func (a StoreAttestor) counts(raw jsonx.Raw, c *Candidate, hex, predicateType string) error {
	verified, err := a.prove(raw, c, hex)
	if err != nil {
		return err
	}

	if err := predicateMatches(verified.Payload, predicateType); err != nil {
		return err
	}

	// The commit-level binding, independent of how the SAN spells the
	// ref: the signing tree must BE the pinned one, where one is pinned.
	switch signed := verified.Extensions.BuildSignerDigest; c.SignerPin {
	case "", signed:
		return nil
	default:
		return fmt.Errorf("signed at %q, not the declared pin %q", signed, c.SignerPin)
	}
}

// prove verifies one bundle under one candidate: an exact identity
// through the BundleVerifier, a published artifact's workflow identity
// through the separate WorkflowVerifier — completed here with the
// attestor's own issuer, exactly as an exact identity is.
func (a StoreAttestor) prove(raw jsonx.Raw, c *Candidate, hex string) (*trust.Verified, error) {
	if c.Workflow == nil {
		return a.bv.Attestation(raw, trust.Identity{SAN: c.Identity, Issuer: a.issuer}, hex)
	}

	wv, ok := a.bv.(verify.WorkflowVerifier)
	if !ok {
		return nil, errNoWorkflowVerifier
	}

	w := c.Workflow

	id, err := trust.NewWorkflowIdentity(w.Workflow, a.issuer, w.Owner, w.Ref, w.Runner)
	if err != nil {
		return nil, err
	}

	return wv.AttestationFromWorkflow(raw, &id, hex)
}

// errNoWorkflowVerifier refuses a published artifact's candidate when
// the cryptographic boundary cannot prove one: refused, never passed.
var errNoWorkflowVerifier = errors.New("this verifier cannot prove an artifact another run signed")

// errNoAttestation names an empty store, so a caller can tell it from
// a bundle that was present and refused.
var errNoAttestation = errors.New("the store holds no attestation for this subject")

// predicateMatches checks a verified payload's predicate type when
// one is required. Empty means any predicate is acceptable.
func predicateMatches(payload []byte, predicateType string) error {
	if predicateType == "" {
		return nil
	}

	stmt, err := jsonx.DecodeForeign[struct {
		PredicateType *string `json:"predicateType"`
	}](payload)
	if err != nil {
		return fmt.Errorf("verified payload is not a statement: %w", err)
	}

	if stmt.PredicateType == nil || *stmt.PredicateType != predicateType {
		return fmt.Errorf("predicate type is not %s", predicateType)
	}

	return nil
}
