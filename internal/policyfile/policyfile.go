// Package policyfile owns the policy document: the one committed file
// an organisation states its conventions in, and the one loader that
// reads it (docs/policy-schema.md).
//
// Each section's type and own rules live in the package that judges by
// it — internal/policy for what `verify` and `emit` read,
// internal/assert for what the audits and the release read,
// internal/population for the population. This package puts them in one
// document, decodes it once and strictly, and holds the rules that span
// sections. Only the command layer imports it: an engine is handed the
// sections it takes, never the file.
package policyfile

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/population"
)

// Document is the policy document, one field per top-level key. No
// section struct is embedded: two embedded structs sharing a key would
// both drop it, silently.
//
// Issuer and trust.provenance are the minimum. Every other section is an
// obligation an organisation declares when it builds the mechanism, and
// a verb that needs an undeclared one refuses at use.
//
// The document carries no version number: its version is the version of
// the stele that reads it, and a key this build does not have is refused
// by its name (docs/versioning.md).
type Document struct {
	// Issuer is the OIDC issuer every signing identity this policy
	// names is vouched for by.
	Issuer             *string                          `json:"issuer"`
	Trust              *policy.Trust                    `json:"trust"`
	Build              *policy.Build                    `json:"build,omitempty"`
	Source             *policy.Source                   `json:"source,omitempty"`
	SLSARootsOfTrust   []policy.RootOfTrust             `json:"slsaRootsOfTrust,omitempty"`
	Evidence           *assert.EvidencePolicy           `json:"evidence,omitempty"`
	Published          *assert.PublishedPolicy          `json:"published,omitempty"`
	Tags               *assert.TagsPolicy               `json:"tags,omitempty"`
	Chains             *assert.ChainsPolicy             `json:"chains,omitempty"`
	Permissions        *assert.PermissionsPolicy        `json:"permissions,omitempty"`
	SignerCertificates *assert.SignerCertificatesPolicy `json:"signerCertificates,omitempty"`
	Population         *population.Declaration          `json:"population,omitempty"`
	ReleasesFrom       assert.ReleaseStarts             `json:"releasesFrom,omitempty"`
	BlastRadius        *assert.BlastRadiusPolicy        `json:"blastRadius,omitempty"`
	DebtFile           *string                          `json:"debtFile,omitempty"`
}

// Load decodes and validates the policy document. It takes the bytes,
// so no caller can hold a document it has not checked. The strict decode
// and validate are the whole gate: a policy written for another stele is
// refused by the name of the key this one cannot read or does not find.
func Load(b []byte) (*Document, error) {
	d, err := jsonx.DecodeBytes[Document](b)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}

	if err := d.validate(); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}

	return d, nil
}

// Verify is what the verify and emit engines are held to: the sections
// they read, and the document's one issuer.
func (d *Document) Verify() *policy.Policy {
	return &policy.Policy{
		Issuer: d.Issuer, Trust: d.Trust, Build: d.Build, Source: d.Source, SLSARootsOfTrust: d.SLSARootsOfTrust,
	}
}

// Assert is what the audits and the release derivations are held to:
// the sections they read, the document's one issuer, and the provenance
// signer trust names.
func (d *Document) Assert() *assert.Policy {
	return &assert.Policy{
		Issuer: d.Issuer, ProvenanceSigner: d.Trust.Provenance.SignerWorkflow, Build: d.Build,
		DebtFile: d.DebtFile, Population: d.Population, ReleasesFrom: d.ReleasesFrom,
		Evidence: d.Evidence, BlastRadius: d.BlastRadius,
		Tags: d.Tags, Chains: d.Chains, Permissions: d.Permissions,
		SignerCertificates: d.SignerCertificates, Published: d.Published,
	}
}

func (d *Document) validate() error {
	if d.Issuer == nil || !strings.HasPrefix(*d.Issuer, "https://") {
		return errors.New("issuer must be present and https")
	}

	// Trust is proven here first: what the audits are held to names its
	// provenance signer.
	if err := d.Verify().Validate(); err != nil {
		return err
	}

	if err := d.Assert().Validate(); err != nil {
		return err
	}

	if err := d.validateArtifacts(); err != nil {
		return err
	}

	if err := d.validateEnrichment(); err != nil {
		return err
	}

	if err := d.validateClassEnrichment(); err != nil {
		return err
	}

	if err := d.validateSourceVerdict(); err != nil {
		return err
	}

	if err := d.validateCanary(); err != nil {
		return err
	}

	return d.validateReachable()
}

// validateArtifacts holds a policy to one statement of what a release
// holds: its own manifest, or the forge's listing and what of it the
// build claims.
func (d *Document) validateArtifacts() error {
	if d.Build != nil && d.Build.Artifacts != nil && d.Evidence != nil {
		return errors.New("build.artifacts narrows the forge's listing, and this policy's evidence section says what" +
			" a release holds")
	}

	return nil
}

// validateEnrichment holds build.enrichment to the identity that signs
// it. An absent section refuses at use, but a DECLARED obligation whose
// proof needs an identity nobody declared could never be proven, so it
// is a malformed policy and refuses at load.
func (d *Document) validateEnrichment() error {
	if d.Build != nil && d.Build.Enrichment != nil && d.Trust.Verdict == nil {
		return errors.New(
			"build.enrichment is declared but trust.verdict is not — " +
				"the enrichment verifies under the verdict identity, so the obligation could never be proven",
		)
	}

	return nil
}

// validateClassEnrichment holds what a class owes on top of
// build.enrichment's universal set to that section's closed set
// (stele#122): one vocabulary, stated once. With no build.enrichment
// declared there is no set to contradict, and the verification that
// needs one refuses at use.
func (d *Document) validateClassEnrichment() error {
	if d.Evidence == nil || d.Build == nil || d.Build.Enrichment == nil {
		return nil
	}

	for _, class := range slices.Sorted(maps.Keys(d.Evidence.Classes)) {
		for _, name := range d.Evidence.Classes[class].Enrichment {
			if !d.Build.Enrichment.Permits(name) {
				return fmt.Errorf("evidence.classes.%s.enrichment names %q, which build.enrichment neither requires"+
					" nor permits — a class owes names from the one closed set", class, name)
			}
		}
	}

	return nil
}

// validateSourceVerdict holds the source verdict to the tags section. A
// source verdict binds a SIGNED tag to its commit: owing one while
// declaring no tag obligation is an obligation nothing can ever meet,
// and the evidence walk would red every release for a reason the policy
// wrote itself.
func (d *Document) validateSourceVerdict() error {
	if d.Evidence != nil && d.Evidence.SourceVerdictBundle != nil && d.Tags == nil {
		return errors.New("evidence.sourceVerdictBundle is declared but the policy declares no tags section — " +
			"a source verdict binds a signed tag, and this policy owes none")
	}

	return nil
}

// validateCanary holds the blast-radius canary to the judged releases.
// The walk that must reproduce it reads no others, so a canary whose tag
// is no release tag, or is before its repository's start, is one no scan
// can ever find.
func (d *Document) validateCanary() error {
	if d.BlastRadius == nil || d.BlastRadius.Canary == nil {
		return nil
	}

	repo, tag := *d.BlastRadius.Canary.Repo, *d.BlastRadius.Canary.Tag
	releases := d.Assert().ReleaseTags()

	if !releases.Selects(tag) {
		return fmt.Errorf("blastRadius.canary names %s %s, which tags.tagPattern %q does not select — "+
			"a release outside the pattern is never scanned, so the canary could never be found",
			repo, tag, *d.Tags.TagPattern)
	}

	if !releases.Judged(repo, tag) {
		return fmt.Errorf("blastRadius.canary names %s %s, which is before the repository's start: "+
			"releasesFrom[%s] is %s — a release before its start is never scanned, so the canary could never be found",
			repo, tag, repo, d.ReleasesFrom[repo])
	}

	return nil
}

// validateReachable refuses a policy that demands more than it
// vouches for. A target level no declared attester reaches is
// unsatisfiable by construction: the judgment would cap below the
// demand on every run, so the disagreement is in the file, not in the
// evidence. Refused at load rather than reported every night.
func (d *Document) validateReachable() error {
	if len(d.SLSARootsOfTrust) == 0 {
		return nil // no map declared: the spec default applies, nothing to contradict
	}

	if d.Build != nil {
		if err := d.reachable("build.targetLevel", *d.Build.TargetLevel); err != nil {
			return err
		}
	}

	if d.Source == nil {
		return nil
	}

	for i, b := range d.Source.ProtectedBranches {
		field := fmt.Sprintf("source.protectedBranches[%d].targetLevel", i)
		if err := d.reachable(field, *b.TargetLevel); err != nil {
			return err
		}
	}

	return nil
}

// reachable reports whether some declared attester is trusted to at
// least the demanded level on that level's track.
func (d *Document) reachable(field, want string) error {
	track, n, ok := policy.ParseLevel(want)
	if !ok {
		return fmt.Errorf("%s must be SLSA_<TRACK>_LEVEL_<N>", field)
	}

	for _, r := range d.SLSARootsOfTrust {
		if trusted, found := r.TrustedTo(track); found && trusted >= n {
			return nil
		}
	}

	return fmt.Errorf(
		"%s demands %s but no slsaRootsOfTrust entry is trusted that far on the %s track",
		field, want, track,
	)
}
