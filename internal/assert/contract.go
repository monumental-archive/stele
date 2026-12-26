// The evidence contract: what one release says it shipped, read from its
// own evidence manifest — declared data, attested and immutable at the
// tag. What the release OWES is the policy's, and never read here.

package assert

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/monumental-archive/stele/internal/evidence"
	"github.com/monumental-archive/stele/internal/verify"
)

// Contract is what one release's evidence manifest declares.
type Contract struct {
	// Classes are the evidence classes the release declared.
	Classes []string
	// ArtifactClasses maps a build subject's asset name to the class
	// that built it.
	ArtifactClasses map[string]string
	// Pins maps each named asset to the bytes the manifest pins for it.
	Pins map[string]string
	// RegistrySubjects are the artifacts the release published
	// somewhere other than its assets, as the verify engine names a
	// subject.
	RegistrySubjects []verify.Subject
}

// ArtifactDemand is what one release's artifacts owe their enrichment
// claims, and the artifacts whose attribution the manifest broke.
type ArtifactDemand struct {
	// Demand is the per-artifact demand handed to the verify engine.
	Demand verify.EnrichmentDemand
	// Defects name each artifact the manifest failed to attribute to a
	// class the policy defines, and how.
	Defects []string
}

// EnrichmentDemand derives what each of a release's artifacts owes its
// enrichment claim — the ONE derivation (stele#122), written where the
// two things it joins already live.
//
// The demand is PER ARTIFACT because the obligation is (stele#206). A
// release's classes are a set of what it shipped, not a property of
// every artifact in it: asking a rust binary for the pgrx tarball's
// base-image claims is asking one artifact to answer for another's
// build. An artifact owes exactly the names of the class the manifest
// attributes it to, in full.
//
// An artifact the manifest attributes to nothing is a DEFECT, and it
// stays held to the whole declared set: omission must not buy leniency.
func (e *EvidencePolicy) EnrichmentDemand(c *Contract, subjects []verify.Subject) *ArtifactDemand {
	declared := e.declaredEnrichment(c)
	out := &ArtifactDemand{Demand: verify.EnrichmentDemand{ByArtifact: map[string][]string{}}}

	for _, s := range subjects {
		owed := e.artifactOwes(c, s.Name, declared)

		if owed.defect != "" {
			out.Defects = append(out.Defects, s.Name+": "+owed.defect)
		}

		if len(owed.names) > 0 {
			out.Demand.ByArtifact[s.Name] = owed.names
		}
	}

	return out
}

// artifactOwed is what one artifact owes its enrichment claims, and
// the defect in its attribution. An empty defect means the attribution
// held.
type artifactOwed struct {
	names  []string
	defect string
}

// artifactOwes answers for ONE artifact: what its class owes, and —
// where the attribution is broken — what to say about it. A defective
// attribution falls back to the whole declared set, never to nothing,
// or a manifest earns leniency by omitting the entry that would have
// cost it.
func (e *EvidencePolicy) artifactOwes(c *Contract, artifact string, declared []string) artifactOwed {
	class, named := c.ArtifactClasses[artifact]

	switch {
	case !named:
		// The checksum manifest pins this artifact and the evidence
		// manifest attributes it to nothing: two documents the same
		// publisher wrote in the same breath, disagreeing about what the
		// release shipped.
		return artifactOwed{names: declared, defect: "the evidence manifest attributes it to no class" + heldTo(declared)}
	case !e.definesClass(class):
		return artifactOwed{names: declared, defect: fmt.Sprintf(
			"built by class %q, which the policy does not define%s", class, heldTo(declared),
		)}
	}

	// Sorted for the same reason the union is: what one artifact owes is
	// a set, and a set has one spelling — so which unmet name a refusal
	// reports does not depend on the order the policy happened to list
	// them in.
	names := slices.Clone(e.Classes[class].Enrichment)
	slices.Sort(names)

	return artifactOwed{names: names}
}

// heldTo names the set a broken attribution leaves an artifact held
// to, and says nothing when there is nothing to name — a clause
// naming an empty set reads as an obligation when it is the absence of
// one.
func heldTo(declared []string) string {
	if len(declared) == 0 {
		return ""
	}

	return fmt.Sprintf(" — held to the whole declared set (%s)", strings.Join(declared, ", "))
}

// declaredEnrichment is the union of what every class this release
// declared owes — the whole set, sorted and deduplicated, because what
// a release declares is a set and a set has one spelling. It is the
// strict fallback, never the per-artifact answer.
func (e *EvidencePolicy) declaredEnrichment(c *Contract) []string {
	var names []string

	for _, class := range c.Classes {
		names = append(names, e.Classes[class].Enrichment...)
	}

	slices.Sort(names)

	return slices.Compact(names)
}

// definesClass reports whether the policy declares this class at all.
func (e *EvidencePolicy) definesClass(class string) bool {
	_, ok := e.Classes[class]

	return ok
}

// PlannedInventories selects, from a release's SBOM assets, the
// documents its inventory plan named — the denominator the release
// decision is measured against (stele#158), derived HERE for the same
// reason EnrichmentDemand is: the obligation is per-class, and the
// class list joins the policy only in the walk.
//
// The plan itself is a build-leg artifact that no longer exists by the
// time a release is judged, so what a release planned is recovered
// through the one vocabulary that outlives it: the prefix obligations
// its classes declare as planned (stele#142's `planned: true`). A
// release whose classes declare none planned no inventories, and the
// decision covers the release as a whole.
func (e *EvidencePolicy) PlannedInventories(c *Contract, sboms []verify.Subject) []verify.Subject {
	var prefixes []string

	for _, class := range c.Classes {
		cp, ok := e.Classes[class]
		if !ok {
			// A class no policy declares owes unknowable evidence; the
			// walk's own class check speaks for it, and inventing an
			// obligation here would be this reader answering that.
			continue
		}

		prefixes = append(prefixes, cp.plannedPrefixes()...)
	}

	var planned []verify.Subject

	for _, s := range sboms {
		for _, prefix := range prefixes {
			if strings.HasPrefix(s.Name, prefix) {
				planned = append(planned, s)

				break
			}
		}
	}

	return planned
}

// Contract reads the evidence manifest of a release that carries one. A
// manifest that is not one this build reads is an error.
func (e *EvidencePolicy) Contract(ctx context.Context, rel *ReleaseView) (*Contract, error) {
	raw, err := rel.Asset(ctx, *e.ManifestAsset)
	if err != nil {
		return nil, fmt.Errorf("assert: manifest of %s: %w", rel, err)
	}

	// Decoded through the ONE manifest definition — the same package
	// the writer renders through, so a manifest the writer can produce
	// and a manifest this reader admits cannot drift apart
	// (internal/evidence).
	doc, err := evidence.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("assert: manifest of %s: %w", rel, err)
	}

	return &Contract{
		Classes:          doc.Classes,
		ArtifactClasses:  doc.ArtifactClasses(),
		Pins:             doc.Pins(),
		RegistrySubjects: registrySubjects(doc.RegistrySubjects()),
	}, nil
}

// registrySubjects restates the manifest's registry entries as the
// verify engine names a subject.
func registrySubjects(entries []evidence.Asset) []verify.Subject {
	out := make([]verify.Subject, 0, len(entries))
	for _, e := range entries {
		out = append(out, verify.Subject{Name: e.Name, SHA256: e.SHA256})
	}

	return out
}
