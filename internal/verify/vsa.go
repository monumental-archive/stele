// VSA verification: the consumer's read of a published verdict,
// implementing the VSA spec's seven-step procedure against the
// policy's expectations. The verdict identity is the org's second
// root of trust; releases the policy grandfathers verify under their
// enumerated legacy root, never under whichever root happens to work.

package verify

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/monumental-archive/stele/internal/enrichment"
	"github.com/monumental-archive/stele/internal/intoto"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/vsa"
)

// VSAVerdict is the proof that a published verdict verified for
// every subject. Constructor: VSA, alone.
type VSAVerdict struct {
	levels         []string
	sourceRevision string
}

// Levels reports the levels every subject's verdict claims, sorted —
// already checked to contain the policy's target. A fold across
// subjects, never a loop survivor.
func (v *VSAVerdict) Levels() []string { return slices.Clone(v.levels) }

// SourceRevision is the commit the release was built from, as the
// verified enrichment claims it — empty when the policy declares no
// enrichment obligation, because a consumer's read of a verdict
// alone cannot know it. Where a declared obligation exists this is a
// fold across subjects, never a loop survivor.
func (v *VSAVerdict) SourceRevision() string { return v.sourceRevision }

// VSA verifies the published verdict over every subject of one
// release: the spec's seven steps and, where the policy declares one,
// the enrichment claim beside each verdict. The enrichment proof is
// part of this procedure and not a second entry point, so no caller
// can take the verdict and decline the obligation (#86).
//
// Steps 1 through 6 prove what every subject's verdict claims, and
// only then does step 7 hold each claim to the policy's target level:
// a release with an unproven subject is refused for that, never for
// the level another subject claims.
//
// demand carries what this release's artifacts owe their enrichment
// claims (three states, documented on EnrichmentDemand).
func VSA(
	ctx context.Context, p *policy.Policy, c Coords, subjects []Subject, pins Pins,
	store *StoreView, bv BundleVerifier, log Logf, demand *EnrichmentDemand,
) (*VSAVerdict, error) {
	switch {
	case p.Trust.Verdict == nil:
		return nil, errors.New("verify: the policy declares no trust.verdict — vsa verification needs one")
	case p.Build == nil:
		return nil, errors.New("verify: the policy declares no build section — vsa verification needs one")
	}

	if err := validateInputs(c, subjects, pins); err != nil {
		return nil, err
	}

	// An incoherent demand is a defect in the POLICIES, refused
	// before any subject is judged — never a finding pinned on a
	// release that did nothing wrong.
	if err := validateDemand(p.Build.Enrichment, demand); err != nil {
		return nil, err
	}

	root := verdictIdentity(p, c, pins)
	resource := p.Build.ResourceURI.For(c.Owner, c.Repo, c.Tag, c.Version())

	// What each subject's verdict claims, in subject order.
	claimed := make([][]string, 0, len(subjects))

	// Revisions are accumulated as a set: the claimed source commit
	// is a fold over every subject, so disagreement is a refusal and
	// never whichever subject the loop ended on (#349 finding 7).
	revisions := map[string]bool{}

	for _, s := range subjects {
		levels, pred, err := vsaForSubject(ctx, p, c, s, root, resource, store, bv, demand)
		if err != nil {
			return nil, err
		}

		claimed = append(claimed, levels)

		if pred != nil {
			revisions[pred.Revision()] = true
		}
	}

	revision, err := oneEnrichmentRevision(revisions)
	if err != nil {
		return nil, err
	}

	log("verify: vsa %s@%s: verdict verified over %d subject(s)", c.Slug(), c.Tag, len(subjects))

	want := *p.Build.TargetLevel

	for i, s := range subjects {
		// The spec's step 7 verbatim: verifiedLevels contains the
		// expected value. The one-per-track rule already held above, so
		// containment cannot be a lower level smuggled beside a higher.
		if !slices.Contains(claimed[i], want) {
			return nil, fmt.Errorf("verify: %s: verifiedLevels does not claim %s", s.Name, want)
		}
	}

	levels := commonLevels(claimed)

	log("verify: vsa %s@%s: verdict claims %v", c.Slug(), c.Tag, levels)

	if revision != "" {
		log("verify: vsa %s@%s: enrichment verified, source revision %s", c.Slug(), c.Tag, revision)
	}

	return &VSAVerdict{levels: levels, sourceRevision: revision}, nil
}

// commonLevels folds the subjects' level lists into the set of values
// present in every one of them, sorted, so neither the subjects' order
// nor any one list's order reaches the result.
func commonLevels(claimed [][]string) []string {
	common := map[string]bool{}

	for _, levels := range claimed {
		for _, level := range levels {
			common[level] = true
		}
	}

	for _, levels := range claimed {
		maps.DeleteFunc(common, func(level string, _ bool) bool { return !slices.Contains(levels, level) })
	}

	return slices.Sorted(maps.Keys(common))
}

// oneEnrichmentRevision collapses the per-subject claims into the one
// commit they must all name. Two revisions across one release's
// subjects means the enrichment describes two builds, which is not a
// fact about this release.
func oneEnrichmentRevision(revisions map[string]bool) (string, error) {
	got := slices.Sorted(maps.Keys(revisions))

	switch len(got) {
	case 0:
		return "", nil
	case 1:
		return got[0], nil
	}

	return "", fmt.Errorf(
		"verify: the release's enrichment claims name %d source revisions %v — one release was built from one commit",
		len(got), got,
	)
}

// verdictIdentity resolves which root of trust this release's
// verdict verifies under: the current verifier, or — for a release
// the policy enumerates as grandfathered history — its named legacy
// signer. A release absent from the list verifies under the current
// root or refuses, loudly; try-each is unrepresentable.
func verdictIdentity(p *policy.Policy, c Coords, pins Pins) verdictRoot {
	workflow, pin := p.Trust.Verdict.VerifierWorkflow.For(c.Owner, c.Repo), pins.Machinery

	for _, lv := range p.Trust.Verdict.LegacyVerdicts {
		if *lv.Repository == c.Slug() && *lv.Tag == c.Tag {
			workflow, pin = lv.SignerWorkflow.For(c.Owner, c.Repo), pins.Signer

			break
		}
	}

	// The claimed verifier is the org verifier in BOTH epochs: the
	// grandfathered verdicts were signed by the org signer on the
	// verifier's behalf, and their predicates already named
	// verify-release as verifier.id. Only the signing identity and
	// its pin switch on the legacy lookup — shadow mode on the real
	// pre-v1.14.0 releases (.github v1.13.0, release-lab v0.20.1) is
	// the proof of this shape.
	return verdictRoot{
		id:  trust.Identity{SAN: workflowSAN(workflow, identityRef(workflow, c, pin)), Issuer: *p.Issuer},
		pin: pin,
		uri: serverURL + "/" + p.Trust.Verdict.VerifierWorkflow.For(c.Owner, c.Repo),
	}
}

// verdictRoot pairs the trust identity a verdict must verify under,
// the commit pin its certificate must carry, and the verifier URI
// its predicate must claim — the first two switch together on the
// legacy lookup, the claim never does.
type verdictRoot struct {
	id  trust.Identity
	pin string
	uri string
}

// vsaForSubject finds and proves one subject's verdict, and its
// enrichment claim where the policy declares one. A VSA-typed bundle
// that fails verification is a refusal, never a pass-over.
//
// The store is walked WHOLE rather than stopping at the first verdict
// — the enrichment claim may sit behind it, and an unreadable bundle
// anywhere in a subject's store is a refusal, which is the stance the
// provenance pass already takes over the same bundles.
func vsaForSubject(
	ctx context.Context, p *policy.Policy, c Coords, s Subject, root verdictRoot, resource string,
	store *StoreView, bv BundleVerifier, demand *EnrichmentDemand,
) ([]string, *enrichment.Predicate, error) {
	bundles, err := store.Bundles(ctx, c.Slug(), s.SHA256)
	if err != nil {
		return nil, nil, fmt.Errorf("verify: %s: no attestation retrievable: %w", s.Name, err)
	}

	// Selection only, from peeked bytes: nothing read here informs a
	// verdict — the judged bytes come from the verified payload.
	enrichType := ""
	if demand != nil && p.Build.Enrichment != nil {
		enrichType = *p.Build.Enrichment.PredicateType
	}

	var verdict *StoredBundle

	var enriched []StoredBundle

	for i := range bundles {
		predicateType, perr := peekPredicateType(s, bundles[i], bv)
		if perr != nil {
			return nil, nil, perr
		}

		switch {
		case predicateType == vsa.PredicateType:
			if verdict == nil {
				verdict = &bundles[i]
			}
		case enrichType != "" && predicateType == enrichType:
			enriched = append(enriched, bundles[i])
		}
	}

	if verdict == nil {
		return nil, nil, fmt.Errorf("verify: %s: no verdict found for this subject", s.Name)
	}

	levels, err := judgeVSA(s, *verdict, root, resource, bv)
	if err != nil {
		return nil, nil, err
	}

	if enrichType == "" {
		return levels, nil, nil
	}

	pred, err := judgeEnrichment(p, c, s, enriched, root, resource, demand.forArtifact(s.Name), bv)
	if err != nil {
		return nil, nil, err
	}

	return levels, pred, nil
}

// peekPredicateType reads one stored bundle's predicate type without
// verifying anything, for selection alone.
func peekPredicateType(s Subject, sb StoredBundle, bv BundleVerifier) (string, error) {
	stmtPeek, err := bv.Peek(sb.Bundle)
	if err != nil {
		return "", fmt.Errorf("verify: %s: unreadable bundle in the store: %w", s.Name, err)
	}

	peek, err := jsonx.DecodeBytes[intoto.Statement](stmtPeek)
	if err != nil {
		return "", fmt.Errorf("verify: %s: bundle payload is not a statement: %w", s.Name, err)
	}

	if peek.PredicateType == nil {
		return "", nil
	}

	return *peek.PredicateType, nil
}

// judgeVSA runs the spec's steps over one bundle: signature and
// subject digest (the trust layer binds both), predicate type,
// verifier identity as a tautology with the certificate, resource,
// result, and levels.
func judgeVSA(
	s Subject, sb StoredBundle, root verdictRoot, resource string, bv BundleVerifier,
) ([]string, error) {
	verified, err := bv.Attestation(sb.Bundle, root.id, s.SHA256)
	if err != nil {
		return nil, fmt.Errorf("verify: %s: verdict bundle refused: %w", s.Name, err)
	}

	// The commit-level binding, independent of how the SAN spells the
	// ref: the workflow tree that signed must BE the pinned one.
	if got := verified.Extensions.BuildSignerDigest; got != root.pin {
		return nil, fmt.Errorf("verify: %s: verdict signed at %q, pin is %q", s.Name, got, root.pin)
	}

	stmt, err := jsonx.DecodeBytes[intoto.Statement](verified.Payload)
	if err != nil {
		return nil, fmt.Errorf("verify: %s: verified payload is not a statement: %w", s.Name, err)
	}

	if verr := stmt.Validate(); verr != nil {
		return nil, fmt.Errorf("verify: %s: %w", s.Name, verr)
	}

	if *stmt.PredicateType != vsa.PredicateType {
		return nil, fmt.Errorf("verify: %s: verified payload is not a verification summary", s.Name)
	}

	pred, err := jsonx.DecodeBytes[vsa.Predicate](stmt.Predicate)
	if err != nil {
		return nil, fmt.Errorf("verify: %s: vsa predicate: %w", s.Name, err)
	}

	if err := pred.Validate(); err != nil {
		return nil, fmt.Errorf("verify: %s: %w", s.Name, err)
	}

	// The spec's step 4, and the org's #264 design: verifier.id must
	// BE the identity that signed — asserted, not taken on faith.
	if *pred.Verifier.ID != root.uri {
		return nil, fmt.Errorf("verify: %s: verifier.id %q is not the signing identity %q",
			s.Name, *pred.Verifier.ID, root.uri)
	}

	if *pred.ResourceURI != resource {
		return nil, fmt.Errorf(
			"verify: %s: verdict names resource %q, expected %q — a VSA naming another resource is rejected",
			s.Name, *pred.ResourceURI, resource,
		)
	}

	if *pred.VerificationResult != vsa.ResultPassed {
		return nil, fmt.Errorf("verify: %s: verificationResult is %q, not %s",
			s.Name, *pred.VerificationResult, vsa.ResultPassed)
	}

	return pred.VerifiedLevels, nil
}
