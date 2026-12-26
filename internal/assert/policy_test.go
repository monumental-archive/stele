// The policy loader's guards: every malformed shape refuses by name.

package assert_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/verify"
)

// minimalMembers is what every policy document declares before the
// section a row is about.
const minimalMembers = `"issuer": "https://token.example.com",
  "trust": {"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}}`

// loadPolicy runs a document through the one loader and hands back the
// sections this package judges by.
func loadPolicy(doc string) (*assert.Policy, error) {
	d, err := policyfile.Load([]byte(doc))
	if err != nil {
		return nil, err
	}

	return d.Assert(), nil
}

func TestLoadPolicyRefusals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		json string
		want string
	}{
		{"unknown field", strings.Replace(testPolicyJSON, `"issuer":`, `"extra": true, "issuer":`, 1), "unknown"},
		{
			"empty classes",
			`{` + minimalMembers + `, "evidence": {"sbomSuffix": ".spdx.json", "checksums": "c.txt",
			  "umbrellaBundle": "u.jsonl", "manifestAsset": "m.json", "classes": {}}}`,
			"classes is empty",
		},
		{
			"a class requiring nothing",
			`{` + minimalMembers + `, "evidence": {"sbomSuffix": ".spdx.json", "checksums": "c.txt",
			  "umbrellaBundle": "u.jsonl", "manifestAsset": "m.json",
			  "classes": {"idle": {"bundles": []}}}}`,
			"requires nothing",
		},
		{
			// The shape's own guards are internal/release's table; this
			// row proves the loader runs them, so a shape the derive leg
			// could not judge is refused with the policy (stele#442).
			"a subject shape of an unknown kind",
			`{` + minimalMembers + `, "evidence": {"sbomSuffix": ".spdx.json", "checksums": "c.txt",
			  "umbrellaBundle": "u.jsonl", "manifestAsset": "m.json",
			  "classes": {"a": {"bundles": ["b"], "subjects": {"kind": "tarballs", "entry": "^x$"}}}}}`,
			`evidence.classes.a.subjects.kind "tarballs" is not a subject shape this stele implements`,
		},
		{
			"a subject shape key no kind reads",
			`{` + minimalMembers + `, "evidence": {"sbomSuffix": ".spdx.json", "checksums": "c.txt",
			  "umbrellaBundle": "u.jsonl", "manifestAsset": "m.json",
			  "classes": {"a": {"bundles": ["b"], "subjects": {"kind": "files", "pattern": "x"}}}}}`,
			`unknown object member name "pattern"`,
		},
		{
			"missing required string",
			`{` + minimalMembers + `, "evidence": {"sbomSuffix": ".spdx.json", "checksums": "c.txt",
			  "umbrellaBundle": "u.jsonl",
			  "classes": {"a": {"bundles": ["b"]}}}}`,
			"manifestAsset",
		},
		{
			"a population declared as nothing",
			strings.Replace(testPolicyJSON, `"evidence": {`,
				`"population": {"repositories": []}, "evidence": {`, 1),
			"population.repositories is empty",
		},
		{
			"a population entry with no repository",
			strings.Replace(testPolicyJSON, `"evidence": {`,
				`"population": {"repositories": [{"tracks": ["build"], "reason": "why"}]}, "evidence": {`, 1),
			"repositories[0].repo is absent or empty",
		},
		{
			"a narrowing with no reason",
			strings.Replace(testPolicyJSON, `"evidence": {`,
				`"population": {"repositories": [{"repo": "signer", "tracks": ["source"]}]}, "evidence": {`, 1),
			"repositories[0].reason is absent or empty",
		},
		{
			"a track name this release does not judge",
			strings.Replace(testPolicyJSON, `"evidence": {`,
				`"population": {"repositories": [{"repo": "a", "tracks": ["BUILD"], `+
					`"reason": "the SlsaResult spelling"}]}, "evidence": {`, 1),
			"no track this release judges",
		},
		{
			"a source verdict owed with no tag obligation",
			strings.Replace(testPolicyJSON, `"evidence": {`,
				`"evidence": {"sourceVerdictBundle": "source-verdict.json",`, 1),
			"evidence.sourceVerdictBundle is declared but the policy declares no tags section",
		},
		{
			"an empty source verdict asset",
			strings.Replace(testPolicyJSON, `"evidence": {`, `"evidence": {"sourceVerdictBundle": "",`, 1),
			"evidence.sourceVerdictBundle is empty",
		},
		{
			"an empty enrichment name",
			strings.Replace(testPolicyJSON, `"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}`,
				`"oci-image": {"bundles": ["attestations-image.intoto.jsonl"], "enrichment": [""]}`, 1),
			"empty dependency name",
		},
		{
			"an asset obligation with no prefix",
			strings.Replace(testPolicyJSON, `"assetPrefixes": [{"prefix": "attestations-extimg-pg"}]`,
				`"assetPrefixes": [{}]`, 1),
			"no prefix",
		},
		{
			"an asset obligation with an empty prefix",
			strings.Replace(testPolicyJSON, `"assetPrefixes": [{"prefix": "attestations-extimg-pg"}]`,
				`"assetPrefixes": [{"prefix": ""}]`, 1),
			"no prefix",
		},
		{
			"a duplicated asset prefix",
			strings.Replace(testPolicyJSON, `"assetPrefixes": [{"prefix": "attestations-extimg-pg"}]`,
				`"assetPrefixes": [{"prefix": "p"}, {"prefix": "p"}]`, 1),
			"names \"p\" twice",
		},
		{
			"a duplicated enrichment name",
			strings.Replace(testPolicyJSON, `"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}`,
				`"oci-image": {"bundles": ["attestations-image.intoto.jsonl"], "enrichment": ["base-images", "base-images"]}`, 1),
			"names \"base-images\" twice",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if _, err := loadPolicy(tt.json); err == nil ||
				!strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

// TestUndeclaredEvidenceRefusesAtUse: a policy declaring no evidence
// section loads, and each engine that reads the section refuses by name
// before it reads anything else.
func TestUndeclaredEvidenceRefusesAtUse(t *testing.T) {
	t.Parallel()

	pol, err := loadPolicy(`{` + minimalMembers + `, "blastRadius": {"osEcosystems": ["debian"]}}`)
	if err != nil {
		t.Fatalf("a policy with no evidence section = %v, want it loaded", err)
	}

	for name, use := range map[string]func() error{
		"the evidence walk": func() error {
			_, uerr := assert.Evidence(t.Context(), pol, nil, nil, nil, nil, nil, nil, nil)

			return uerr
		},
		"the blast-radius walk": func() error {
			_, uerr := assert.BlastRadius(t.Context(), pol, nil, nil, nil, nil, nil, nil)

			return uerr
		},
		"the class declaration": func() error {
			_, uerr := pol.DeclareClasses([]string{"oci-image"}, nil)

			return uerr
		},
	} {
		if uerr := use(); uerr == nil || uerr.Error() != "assert: the policy declares no evidence section" {
			t.Errorf("%s = %v, want the undeclared section refused", name, uerr)
		}
	}
}

// TestTagsPolicyRefusals: the tags section is optional, but declared
// means every field, validated strictly (stele#83).
func TestTagsPolicyRefusals(t *testing.T) {
	t.Parallel()

	const base = `{` + minimalMembers + `,
	  "evidence": {"sbomSuffix": ".spdx.json", "checksums": "c.txt",
	    "umbrellaBundle": "u.jsonl", "manifestAsset": "m.json", 	    "classes": {"a": {"bundles": ["b"]}}},
	  "tags": {"tagPattern": "^v[0-9]", "taggerName": "mint[bot]",
	    "identityPattern": "^https://github\\.com/acme/", "proofFloor": {"floor": "certificate-transparency"},
	    "unsigned": ["gadget"]}}`

	if _, err := loadPolicy(base); err != nil {
		t.Fatalf("the base tags policy must load: %v", err)
	}

	// The source verdict's asset beside the tag obligation it binds is a
	// complete declaration (stele#391).
	owed := strings.Replace(base, `"manifestAsset": "m.json",`,
		`"manifestAsset": "m.json", "sourceVerdictBundle": "source-verdict.json",`, 1)
	if _, err := loadPolicy(owed); err != nil {
		t.Fatalf("a source verdict owed beside the tags section must load: %v", err)
	}

	tests := []struct {
		name string
		from string
		to   string
		want string
	}{
		{"missing tagger", `"taggerName": "mint[bot]",`, ``, "taggerName"},
		{"bad tag pattern", `"tagPattern": "^v[0-9]"`, `"tagPattern": "("`, "pattern"},
		{
			"bad identity pattern", `"identityPattern": "^https://github\\.com/acme/"`,
			`"identityPattern": "("`, "pattern",
		},
		{
			"missing proof floor", `"proofFloor": {"floor": "certificate-transparency"},`, ``,
			"proofFloor",
		},
		{
			"unknown proof floor", `"proofFloor": {"floor": "certificate-transparency"}`,
			`"proofFloor": {"floor": "vibes"}`, "not a floor this verifier judges",
		},
		{
			"a proof floor that names none", `"proofFloor": {"floor": "certificate-transparency"}`,
			`"proofFloor": {}`, "tags.proofFloor.floor is absent or empty",
		},
		{"an unsigned repository with no name", `"unsigned": ["gadget"]`, `"unsigned": [""]`, "tags.unsigned[0] is empty"},
		{
			"an unsigned repository named twice", `"unsigned": ["gadget"]`, `"unsigned": ["gadget", "widget", "gadget"]`,
			"tags.unsigned[2] names gadget twice",
		},
		{"issuer missing beside tags", `"issuer": "https://token.example.com",`, ``, "issuer"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			doc := strings.Replace(base, tt.from, tt.to, 1)
			if doc == base {
				t.Fatalf("mutation %q did not apply", tt.from)
			}

			if _, err := loadPolicy(doc); err == nil ||
				!strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

// enrichedPolicy is the test policy with enrichment names hung off two
// of its three classes: oci-image owes one, pgrx-extension owes two
// (declared out of order, so sorting is observable), rust-crate owes
// none.
func enrichedPolicy(t *testing.T) *assert.Policy {
	t.Helper()

	enriched := strings.Replace(testPolicyJSON,
		`"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]},`,
		`"oci-image": {"bundles": ["attestations-image.intoto.jsonl"], "enrichment": ["base-images"]},`, 1)
	enriched = strings.Replace(enriched,
		`"assetPrefixes": [{"prefix": "attestations-extimg-pg"}]`,
		`"assetPrefixes": [{"prefix": "attestations-extimg-pg"}], "enrichment": ["pgrx-base", "base-images"]`, 1)

	p, err := loadPolicy(enriched)
	if err != nil {
		t.Fatalf("policy: %v", err)
	}

	return p
}

// app and ext are one artifact of each enriched class.
var demandSubjects = []verify.Subject{
	{Name: "app.tar.gz", SHA256: strings.Repeat("a", 64)},
	{Name: "ext.tar.gz", SHA256: strings.Repeat("b", 64)},
}

// TestEnrichmentDemand pins what each artifact owes (stele#206): exactly
// its own class's names, in full. An artifact the manifest does not
// attribute to a class the policy defines is a defect, held to the whole
// declared set (ruling (a)).
func TestEnrichmentDemand(t *testing.T) {
	t.Parallel()

	const (
		app = "app.tar.gz"
		ext = "ext.tar.gz"
	)

	both := []string{"oci-image", "pgrx-extension"}
	whole := []string{"base-images", "pgrx-base"}

	for _, tt := range []struct {
		name    string
		c       assert.Contract
		owed    map[string][]string
		defects []string
	}{
		{
			name: "each artifact owes its own class's names",
			c:    assert.Contract{Classes: both, ArtifactClasses: map[string]string{app: "oci-image", ext: "pgrx-extension"}},
			owed: map[string][]string{app: {"base-images"}, ext: whole},
		},
		{
			name: "an artifact of a class that owes nothing owes nothing",
			c:    assert.Contract{Classes: both, ArtifactClasses: map[string]string{app: "rust-crate", ext: "pgrx-extension"}},
			owed: map[string][]string{ext: whole},
		},
		{
			name: "an artifact the manifest omits is held to the whole set",
			c:    assert.Contract{Classes: both, ArtifactClasses: map[string]string{app: "oci-image"}},
			owed: map[string][]string{app: {"base-images"}, ext: whole},
			defects: []string{
				"ext.tar.gz: the evidence manifest attributes it to no class — held to the whole declared set" +
					" (base-images, pgrx-base)",
			},
		},
		{
			name: "an artifact attributed to a class the policy does not define is too",
			c:    assert.Contract{Classes: both, ArtifactClasses: map[string]string{app: "oci-image", ext: "conjured"}},
			owed: map[string][]string{app: {"base-images"}, ext: whole},
			defects: []string{
				`ext.tar.gz: built by class "conjured", which the policy does not define — held to the whole` +
					" declared set (base-images, pgrx-base)",
			},
		},
		{
			name: "a broken attribution with nothing to name is still a defect",
			c:    assert.Contract{Classes: []string{"rust-crate"}},
			owed: map[string][]string{},
			defects: []string{
				"app.tar.gz: the evidence manifest attributes it to no class",
				"ext.tar.gz: the evidence manifest attributes it to no class",
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ad := enrichedPolicy(t).Evidence.EnrichmentDemand(&tt.c, demandSubjects)

			if !maps.EqualFunc(ad.Demand.ByArtifact, tt.owed, slices.Equal) {
				t.Errorf("demand = %v, want %v", ad.Demand.ByArtifact, tt.owed)
			}

			if !slices.Equal(ad.Defects, tt.defects) {
				t.Errorf("defects = %q, want %q", ad.Defects, tt.defects)
			}
		})
	}
}
