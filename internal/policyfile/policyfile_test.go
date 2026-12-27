// The one loader's own rules: what the smallest document is, that every
// section is optional and reaches the engine that judges by it, and the
// rules that span two sections. A section's own rules are its package's
// tests.

package policyfile_test

import (
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/policyfile"
)

// The members a document is composed from: one per section, each valid
// alone.
const (
	issuerMember = `"issuer": "https://token.example.com"`
	trustMember  = `"trust": {"provenance": {"signerWorkflow": "{owner}/{repo}/.github/workflows/release.yml"}}`
	// verdictMember is trust with the verdict identity beside it.
	verdictMember = `"trust": {
    "provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"},
    "verdict": {"verifierWorkflow": "acme/canon/.github/workflows/verify-release.yml"}
  }`
	buildMember = `"build": {
    "buildTypes": {
      "https://actions.github.io/buildtypes/workflow/v1": {"externalParameterKeys": ["workflow"]}
    },
    "refs": ["refs/tags/{tag}"],
    "resourceUri": "pkg:github/{owner}/{repo}@v{version}",
    "sourceRepository": "https://github.com/{owner}/{repo}",
    "targetLevel": "SLSA_BUILD_LEVEL_3",
    "runnerEnvironments": ["github-hosted"]
  }`
	enrichedBuildMember = `"build": {
    "buildTypes": {
      "https://actions.github.io/buildtypes/workflow/v1": {"externalParameterKeys": ["workflow"]}
    },
    "refs": ["refs/tags/{tag}"],
    "resourceUri": "pkg:github/{owner}/{repo}@v{version}",
    "sourceRepository": "https://github.com/{owner}/{repo}",
    "targetLevel": "SLSA_BUILD_LEVEL_3",
    "runnerEnvironments": ["github-hosted"],
    "enrichment": {
      "predicateType": "https://acme.example/attestations/build-enrichment/v1",
      "required": ["toolbelt-lock"],
      "permitted": ["base-images"]
    }
  }`
	sourceMember = `"source": {
    "identity": "https://github.com/{owner}/{repo}/.github/workflows/source-attest.yml@refs/heads/main",
    "provenancePredicateType": "https://acme.example/attestations/source-provenance/v1",
    "propertyPrefix": "ACME_SOURCE_",
    "resourceUri": "git+https://github.com/{owner}/{repo}",
    "protectedBranches": [
      {"name": "main", "notesRef": "refs/notes/commits", "targetLevel": "SLSA_SOURCE_LEVEL_3", "levels": [{
        "level": "SLSA_SOURCE_LEVEL_3",
        "requiredProperties": [{"name": "ACME_SOURCE_GATED", "since": "2026-08-09T16:29:06Z"}]
      }]}
    ],
    "healedContinuity": false,
    "underclaimLevel": "SLSA_SOURCE_LEVEL_2"
  }`
	tagsMember = `"tags": {
    "tagPattern": "^v[0-9]", "taggerName": "mint[bot]", "identityPattern": "^https://github\\.com/acme/",
    "proofFloor": {"floor": "certificate-transparency"},
    "unsigned": ["gadget"]
  }`
	publishedMember = `"published": {"registries": [
    {"extension": ".crate", "url": "https://static.example/{name}/{name}-{version}.crate", "coordinate": "file"}
  ]}`
	chainsMember      = `"chains": {"exceptions": [{"repo": "lab", "reason": "lab-first activation"}]}`
	permissionsMember = `"permissions": {"callerDirs": [".github/workflows"]}`
	signersMember     = `"signerCertificates": {
    "log": "https://ct.example/2026",
    "signers": [{"workflow": "acme/signer/.github/workflows/sign.yml", "callers": ["acme/canon"]}]
  }`
	populationMember   = `"population": {"repositories": [{"repo": "widget"}]}`
	releasesFromMember = `"releasesFrom": {"widget": "v1.0.0"}`
	blastRadiusMember  = `"blastRadius": {"osEcosystems": ["debian"]}`
	debtFileMember     = `"debtFile": "security/debt.txt"`
)

// evidenceMember is an evidence section over one class, with the given
// members added to the section and to the class.
func evidenceMember(section, class string) string {
	return `"evidence": {` + section + `
    "sbomSuffix": ".spdx.json", "checksums": "checksums.txt",
    "umbrellaBundle": "attestations.intoto.jsonl", "manifestAsset": "evidence-manifest.json",
    "classes": {"oci-image": {` + class + `"bundles": ["attestations-image.intoto.jsonl"]}}
  }`
}

// rootsMember is a map trusting one attester to the given levels.
func rootsMember(levels string) string {
	return `"slsaRootsOfTrust": [{"attesterId": "https://github.com/acme/signer", "maxLevels": [` + levels + `]}]`
}

// canaryMember is a blast-radius section whose canary is widget's
// release at tag; releasesFromMember starts widget at v1.0.0.
func canaryMember(tag string) string {
	return `"blastRadius": {"osEcosystems": ["debian"], ` +
		`"canary": {"repo": "widget", "tag": "` + tag + `", "advisory": "GHSA-1"}}`
}

// document composes the members into a document.
func document(members ...string) []byte {
	return []byte("{\n  " + strings.Join(members, ",\n  ") + "\n}")
}

// TestLoadMinimal: an issuer and a provenance identity are a whole
// policy (#82), with no version number beside them (#674), and every
// section it leaves out reaches both engines as absent.
func TestLoadMinimal(t *testing.T) {
	t.Parallel()

	d, err := policyfile.Load(document(issuerMember, trustMember))
	if err != nil {
		t.Fatalf("Load minimal = %v — issuer plus a provenance identity must be a valid policy", err)
	}

	if *d.Issuer != "https://token.example.com" {
		t.Errorf("issuer = %q", *d.Issuer)
	}

	v := d.Verify()
	if v.Issuer != d.Issuer || v.Trust != d.Trust || v.Build != nil || v.Source != nil || v.SLSARootsOfTrust != nil {
		t.Errorf("Verify() = %+v, want the issuer and trust alone", v)
	}

	a := d.Assert()
	if a.Issuer != d.Issuer || a.ProvenanceSigner != d.Trust.Provenance.SignerWorkflow {
		t.Errorf("Assert() = %+v, want the document's issuer and provenance signer", a)
	}

	if a.Evidence != nil || a.Published != nil || a.Tags != nil || a.Chains != nil || a.Permissions != nil ||
		a.SignerCertificates != nil || a.Population != nil || a.ReleasesFrom != nil || a.BlastRadius != nil ||
		a.DebtFile != nil || a.Build != nil {
		t.Errorf("Assert() = %+v, want no section", a)
	}
}

// TestLoadUnion: one document declaring every section loads, and each
// section reaches the engine that judges by it as the document decoded
// it — never dropped, never copied.
func TestLoadUnion(t *testing.T) {
	t.Parallel()

	d, err := policyfile.Load(document(
		issuerMember, verdictMember, enrichedBuildMember, sourceMember,
		rootsMember(`"SLSA_BUILD_LEVEL_3", "SLSA_SOURCE_LEVEL_3"`),
		evidenceMember(`"sourceVerdictBundle": "source.json",`,
			`"enrichment": ["base-images"], `),
		publishedMember, tagsMember, chainsMember, permissionsMember, signersMember, populationMember,
		releasesFromMember, blastRadiusMember, debtFileMember,
	))
	if err != nil {
		t.Fatalf("Load of a document declaring every section = %v", err)
	}

	v := d.Verify()
	if v.Trust == nil || v.Trust != d.Trust || v.Build == nil || v.Build != d.Build ||
		v.Source == nil || v.Source != d.Source || len(v.SLSARootsOfTrust) != 1 {
		t.Errorf("Verify() = %+v, want the document's own sections", v)
	}

	a := d.Assert()

	for name, same := range map[string]bool{
		"build":              a.Build != nil && a.Build == d.Build,
		"evidence":           a.Evidence != nil && a.Evidence == d.Evidence,
		"published":          a.Published != nil && a.Published == d.Published,
		"tags":               a.Tags != nil && a.Tags == d.Tags,
		"chains":             a.Chains != nil && a.Chains == d.Chains,
		"permissions":        a.Permissions != nil && a.Permissions == d.Permissions,
		"signerCertificates": a.SignerCertificates != nil && a.SignerCertificates == d.SignerCertificates,
		"population":         a.Population != nil && a.Population == d.Population,
		"releasesFrom":       a.ReleasesFrom["widget"] == "v1.0.0",
		"blastRadius":        a.BlastRadius != nil && a.BlastRadius == d.BlastRadius,
		"debtFile":           a.DebtFile != nil && a.DebtFile == d.DebtFile,
	} {
		if !same {
			t.Errorf("Assert() does not hand over the document's %s section", name)
		}
	}
}

// TestLoadRefusals: every refusal the document itself makes, message
// whole. Each row is one fact wrong.
func TestLoadRefusals(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		doc  []byte
		want string
	}{
		{
			// The version number older documents declared (stele#674): no
			// shim reads and discards it.
			"a document still carrying the version number", document(`"schema": 11`, issuerMember, trustMember),
			`policy: jsonx: decode: unknown object member name "schema"`,
		},
		{
			"a key no section owns", document(issuerMember, trustMember, `"surprise": true`),
			`policy: jsonx: decode: unknown object member name "surprise"`,
		},
		{"no issuer", document(trustMember), "policy: issuer must be present and https"},
		{
			"an issuer over http", document(`"issuer": "http://token.example.com"`, trustMember),
			"policy: issuer must be present and https",
		},
		{"no trust", document(issuerMember), "policy: trust is absent"},
		{
			"a build that narrows a listing the evidence section replaces",
			document(issuerMember, trustMember, evidenceMember("", ""), strings.Replace(buildMember,
				`"refs": `, `"artifacts": ["{repo}-*"], "refs": `, 1)),
			"policy: build.artifacts narrows the forge's listing, and this policy's evidence section says what a release" +
				" holds",
		},
		{
			"a section's own rule, in the sections verify reads", document(issuerMember, trustMember, `"build": {}`),
			"policy: build.buildTypes is absent or empty — a verifier accepting no buildType verifies nothing",
		},
		{
			"a section's own rule, in the sections the audits read",
			document(issuerMember, trustMember, `"permissions": {}`),
			"policy: permissions.callerDirs is absent or empty — a join with no callers judges nothing",
		},
		{
			"a start that is no version",
			document(issuerMember, trustMember, `"releasesFrom": {"widget": "v1.0.0", "gadget": "pending"}`),
			`policy: releasesFrom[gadget] "pending" is not a release version: invalid semantic version`,
		},
		{
			"an enrichment obligation with no identity to prove it under",
			document(issuerMember, trustMember, enrichedBuildMember),
			"policy: build.enrichment is declared but trust.verdict is not — " +
				"the enrichment verifies under the verdict identity, so the obligation could never be proven",
		},
		{
			// A rolling image's signer is trust.provenance's, stated once
			// (stele#494): the key that restated it is gone.
			"a continuous section naming its own signer",
			document(issuerMember, trustMember, evidenceMember(`"continuous": {"signerWorkflow": "acme/signer/s.yml"},`, "")),
			`policy: jsonx: decode: unknown object member name "signerWorkflow" within "/evidence/continuous"`,
		},
		{
			"a class owing a name outside the closed set",
			document(issuerMember, verdictMember, enrichedBuildMember,
				evidenceMember("", `"enrichment": ["base-images", "compiler"], `)),
			`policy: evidence.classes.oci-image.enrichment names "compiler", which build.enrichment neither requires` +
				" nor permits — a class owes names from the one closed set",
		},
		{
			"a source verdict owed with no tag to bind",
			document(issuerMember, trustMember, evidenceMember(
				`"sourceVerdictBundle": "source.json",`, "",
			)),
			"policy: evidence.sourceVerdictBundle is declared but the policy declares no tags section — " +
				"a source verdict binds a signed tag, and this policy owes none",
		},
		{
			"a canary before its repository's start",
			document(issuerMember, trustMember, releasesFromMember, canaryMember("v0.9.0")),
			"policy: blastRadius.canary names widget v0.9.0, which is before the repository's start: " +
				"releasesFrom[widget] is v1.0.0 — a release before its start is never scanned, " +
				"so the canary could never be found",
		},
		{
			"a canary whose tag is no release tag",
			document(issuerMember, trustMember, tagsMember, canaryMember("pkg-v1.0.0")),
			"policy: blastRadius.canary names widget pkg-v1.0.0, which tags.tagPattern \"^v[0-9]\" does not select — " +
				"a release outside the pattern is never scanned, so the canary could never be found",
		},
		{
			"a build target no declared attester reaches",
			document(issuerMember, trustMember, buildMember, rootsMember(`"SLSA_BUILD_LEVEL_2"`)),
			"policy: build.targetLevel demands SLSA_BUILD_LEVEL_3 but no slsaRootsOfTrust entry is trusted that far" +
				" on the BUILD track",
		},
		{
			"a branch target no declared attester reaches",
			document(issuerMember, trustMember, sourceMember, rootsMember(`"SLSA_SOURCE_LEVEL_2"`)),
			"policy: source.protectedBranches[0].targetLevel demands SLSA_SOURCE_LEVEL_3 but no slsaRootsOfTrust" +
				" entry is trusted that far on the SOURCE track",
		},
		{
			// Nobody is trusted on SOURCE at all, which is a different
			// shape from being trusted too little.
			"a track no declared attester is trusted on",
			document(issuerMember, trustMember, sourceMember, rootsMember(`"SLSA_BUILD_LEVEL_3"`)),
			"policy: source.protectedBranches[0].targetLevel demands SLSA_SOURCE_LEVEL_3 but no slsaRootsOfTrust" +
				" entry is trusted that far on the SOURCE track",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			d, err := policyfile.Load(tt.doc)
			if err == nil || err.Error() != tt.want {
				t.Fatalf("Load = %v, want %q", err, tt.want)
			}

			if d != nil {
				t.Error("Load returned a document beside its refusal")
			}
		})
	}
}

// TestLoadRefusesAKeyStartsReplaced (stele#677): each key that said when
// one mechanism began is refused by its own name. None is read, and none
// is discarded in silence.
func TestLoadRefusesAKeyStartsReplaced(t *testing.T) {
	t.Parallel()

	inTags := func(member string) string { return strings.Replace(tagsMember, `"tags": {`, `"tags": {`+member+`,`, 1) }
	inFloor := func(member string) string {
		return strings.Replace(tagsMember, `"proofFloor": {`, `"proofFloor": {`+member+`,`, 1)
	}
	inEvidence := func(member string) string { return evidenceMember(member+`,`, "") }
	inClass := func(member string) string { return evidenceMember("", member+`,`) }

	for _, tt := range []struct{ key, member, within string }{
		{"storeVsaFromVersion", inEvidence(`"storeVsaFromVersion": "1.0.0"`), "/evidence"},
		{"decisionFromVersion", inEvidence(`"decisionFromVersion": "1.0.0"`), "/evidence"},
		{"enrichmentFromVersion", inEvidence(`"enrichmentFromVersion": "1.0.0"`), "/evidence"},
		{"manifestSchemaFromVersion", inEvidence(`"manifestSchemaFromVersion": "1.0.0"`), "/evidence"},
		{"sourceVerdictFromVersion", inEvidence(`"sourceVerdictFromVersion": "1.0.0"`), "/evidence"},
		{"legacyVsaBundles", inClass(`"legacyVsaBundles": ["old.jsonl"]`), "/evidence/classes/oci-image"},
		{
			"owedFrom", inClass(`"assetPrefixes": [{"prefix": "sbom-", "owedFrom": "1.0.0"}]`),
			"/evidence/classes/oci-image/assetPrefixes/0",
		},
		{
			"legacyVerdicts", strings.Replace(verdictMember, `"verdict": {`, `"verdict": {"legacyVerdicts": [],`, 1),
			"/trust/verdict",
		},
		{"epochs", inTags(`"epochs": {"widget": "v1.0.0"}`), "/tags"},
		{"from", inFloor(`"from": {"widget": "v1.0.0"}`), "/tags/proofFloor"},
		{"before", inFloor(`"before": "certificate-transparency"`), "/tags/proofFloor"},
	} {
		t.Run(tt.key, func(t *testing.T) {
			t.Parallel()

			members := []string{issuerMember, tt.member}
			if !strings.HasPrefix(tt.member, `"trust"`) {
				members = append(members, trustMember)
			}

			want := `policy: jsonx: decode: unknown object member name "` + tt.key + `" within "` + tt.within + `"`
			if _, err := policyfile.Load(document(members...)); err == nil || err.Error() != want {
				t.Fatalf("Load = %v, want %q", err, want)
			}
		})
	}
}

// TestSpanningRulesAskOnlyDeclaredSections: a rule over two sections
// has nothing to contradict while one of them is absent, so each half
// loads alone.
func TestSpanningRulesAskOnlyDeclaredSections(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		doc  []byte
	}{
		{
			"class enrichment names with no build section",
			document(issuerMember, trustMember, evidenceMember("", `"enrichment": ["compiler"], `)),
		},
		{
			"class enrichment names with no build.enrichment",
			document(issuerMember, trustMember, buildMember, evidenceMember("", `"enrichment": ["compiler"], `)),
		},
		{
			"a canary at its repository's start",
			document(issuerMember, trustMember, releasesFromMember, canaryMember("v1.0.0")),
		},
		{
			"a build's own artifacts, and no evidence section",
			document(issuerMember, trustMember, strings.Replace(buildMember,
				`"refs": `, `"artifacts": ["{repo}-*"], "refs": `, 1)),
		},
		{"a canary with no start declared", document(issuerMember, trustMember, canaryMember("v0.9.0"))},
		{
			"a canary the pattern selects",
			document(issuerMember, trustMember, tagsMember, canaryMember("v1.0.0")),
		},
		{"a canary with no pattern declared", document(issuerMember, trustMember, canaryMember("pkg-v1.0.0"))},
		{"targets with no roots of trust", document(issuerMember, trustMember, buildMember, sourceMember)},
		{
			// The adopter who publishes binaries and makes no source
			// claim: the map is held to the targets that exist.
			"a build target the map reaches, and no source section",
			document(issuerMember, trustMember, buildMember, rootsMember(`"SLSA_BUILD_LEVEL_3"`)),
		},
		{
			"a source target the map reaches, and no build section",
			document(issuerMember, trustMember, sourceMember, rootsMember(`"SLSA_SOURCE_LEVEL_4"`)),
		},
		{"roots of trust alone", document(issuerMember, trustMember, rootsMember(`"SLSA_BUILD_LEVEL_1"`))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if _, err := policyfile.Load(tt.doc); err != nil {
				t.Fatalf("Load = %v, want the document accepted", err)
			}
		})
	}
}
