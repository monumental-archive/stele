package policy_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/policyfile"
)

// valid is a complete, passing document. Each refusal case below is
// this document with exactly one fact broken, so a failing row names
// its guard and nothing else.
const valid = `{
  "schema": 10,
  "issuer": "https://token.example.com",
  "trust": {
    "provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"},
    "verdict": {
      "verifierWorkflow": "acme/canon/.github/workflows/verify-release.yml",
      "legacyVerdicts": [
        {"repository": "acme/lab", "tag": "v0.1.0", "signerWorkflow": "acme/signer/.github/workflows/sign.yml"}
      ]
    },
    "decision": {
      "signerWorkflow": "acme/canon/.github/workflows/publish.yml",
      "predicateType": "https://acme.example/attestations/release-decision/v1",
      "requiredConclusion": "OPEN"
    }
  },
  "build": {
    "buildTypes": {
      "https://actions.github.io/buildtypes/workflow/v1": {"externalParameterKeys": ["workflow", "inputs"]}
    },
    "resourceUri": "pkg:github/{owner}/{repo}@v{version}",
    "sourceRepository": "https://github.com/{owner}/{repo}",
    "targetLevel": "SLSA_BUILD_LEVEL_3",
    "runnerEnvironments": ["github-hosted"]
  },
  "source": {
    "identity": "https://github.com/{owner}/{repo}/.github/workflows/source-attest.yml@refs/heads/main",
    "provenancePredicateType": "https://acme.example/attestations/source-provenance/v1",
    "propertyPrefix": "ACME_SOURCE_",
    "resourceUri": "git+https://github.com/{owner}/{repo}",
    "protectedBranches": [
      {
        "name": "main",
        "notesRef": "refs/notes/commits",
        "targetLevel": "SLSA_SOURCE_LEVEL_3",
        "levels": [{"level": "SLSA_SOURCE_LEVEL_3", "requiredProperties": [
          {"name": "ACME_SOURCE_GATED", "since": "2026-08-09T16:29:06+01:00"}
        ]}],
        "legacyLeaves": [
          {"repository": "acme/canon",
           "revision": "e1ad2dde9fd24fc521b4b37453dac052e655212b",
           "reason": "pre-v2 healed fork"}
        ]
      }
    ],
    "healedContinuity": true,
    "underclaimLevel": "SLSA_SOURCE_LEVEL_2"
  }
}`

// branchEntry is one more protected branch, its ledger in its own ref.
func branchEntry(name, notesRef string) string {
	return `{"name": "` + name + `", "notesRef": "` + notesRef + `", "targetLevel": "SLSA_SOURCE_LEVEL_3",
      "levels": [{"level": "SLSA_SOURCE_LEVEL_3", "requiredProperties": [
        {"name": "ACME_SOURCE_DCO", "since": "2026-08-09T16:29:06+01:00"}]}]}`
}

// mutate applies one JSON-text substitution to the valid document.
// Every old string below occurs exactly once there, asserted by the
// helper so a refactor of the fixture cannot silently blunt a row.
func mutate(t *testing.T, from, to string) string {
	t.Helper()

	if n := strings.Count(valid, from); n != 1 {
		t.Fatalf("mutation target %q occurs %d times in the valid document, want exactly 1", from, n)
	}

	return strings.Replace(valid, from, to, 1)
}

const wantUnknownField = "unknown field"

func TestLoadValid(t *testing.T) {
	t.Parallel()

	p, err := policyfile.Load([]byte(valid))
	if err != nil {
		t.Fatalf("Load(valid) = %v", err)
	}

	if got := p.Trust.Provenance.SignerWorkflow.For("acme", "widget"); got != "acme/signer/.github/workflows/sign.yml" {
		t.Errorf("signerWorkflow = %q", got)
	}

	if got := len(p.Source.ProtectedBranches[0].Levels[0].RequiredProperties); got != 1 {
		t.Errorf("requiredProperties length = %d, want 1", got)
	}
}

// TestLoadWithoutDecision pins the optional section: a release
// decision is an obligation an org declares, never a precondition of
// using the verifier — a fresh adopter or a single repository omits
// the section and the policy loads; a partial declaration still
// refuses field by field (the row above).
func TestLoadWithoutDecision(t *testing.T) {
	t.Parallel()

	trimmed := strings.Replace(valid, `"decision": {
      "signerWorkflow": "acme/canon/.github/workflows/publish.yml",
      "predicateType": "https://acme.example/attestations/release-decision/v1",
      "requiredConclusion": "OPEN"
    }`, `"decision": null`, 1)

	p, err := policyfile.Load([]byte(trimmed))
	if err != nil {
		t.Fatalf("Load without trust.decision = %v — the section must be optional", err)
	}

	if p.Trust.Decision != nil {
		t.Fatal("an absent section decoded as present")
	}
}

// TestLoadTemplatedIdentities: workflow identities are roles — the
// self-attesting template is accepted, and only {owner}/{repo} are
// vocabulary (a per-tag identity is a wildcard, not a role). The three
// source templates hold to the same two (stele#570).
func TestLoadTemplatedIdentities(t *testing.T) {
	t.Parallel()

	templated := strings.Replace(valid,
		`"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}`,
		`"provenance": {"signerWorkflow": "{owner}/{repo}/.github/workflows/release.yml"}`, 1)
	if _, err := policyfile.Load([]byte(templated)); err != nil {
		t.Fatalf("Load templated signerWorkflow = %v — the self-attesting role must be expressible", err)
	}

	const (
		field     = "trust.provenance.signerWorkflow"
		admits    = " — it admits only {owner} {repo}"
		malformed = field + " must be present and owner/repo/path-to-workflow"
	)

	for bad, want := range map[string]string{
		"{owner}/{repo}/.github/workflows/{tag}.yml":   field + " carries placeholder {tag}" + admits,
		"{owner}/{typo}/.github/workflows/release.yml": field + " carries placeholder {typo}" + admits,
		"{owner}/{repo}": malformed,
		"":               malformed,
	} {
		doc := strings.Replace(valid,
			`"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}`,
			`"provenance": {"signerWorkflow": "`+bad+`"}`, 1)
		if _, err := policyfile.Load([]byte(doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Load signerWorkflow %q = %v, want %q", bad, err, want)
		}
	}

	// A chain belongs to a branch and its links are signed before any
	// tag exists: the source templates take the repository's two
	// placeholders and refuse the release's.
	const legacy = "https://github.com/acme/widget/old.yml@refs/heads/main"

	withLegacy := strings.Replace(valid, `"propertyPrefix":`,
		`"legacyIdentity": {"identity": "`+legacy+`"}, "propertyPrefix":`, 1)

	for _, f := range []struct{ field, value string }{
		{"source.identity", "https://github.com/{owner}/{repo}/.github/workflows/source-attest.yml@refs/heads/main"},
		{"source.legacyIdentity.identity", legacy},
		{"source.resourceUri", "git+https://github.com/{owner}/{repo}"},
	} {
		if strings.Count(withLegacy, `"`+f.value+`"`) != 1 {
			t.Fatalf("the fixture does not state %s exactly once", f.field)
		}

		load := func(value string) error {
			_, err := policyfile.Load([]byte(strings.Replace(withLegacy, `"`+f.value+`"`, `"`+value+`"`, 1)))

			return err
		}

		if err := load("https://forge.example/{owner}/{repo}"); err != nil {
			t.Errorf("Load %s templated on the repository = %v", f.field, err)
		}

		for _, ph := range []string{"{tag}", "{version}"} {
			want := f.field + " carries placeholder " + ph + " — it admits only {owner} {repo}"
			if err := load("https://forge.example/{owner}/{repo}@" + ph); err == nil ||
				!strings.Contains(err.Error(), want) {
				t.Errorf("Load %s carrying %s = %v, want %q", f.field, ph, err, want)
			}
		}
	}
}

// schemaPlusOne renders the epoch this build does NOT implement. A
// guard must not carry a second hand-maintained copy of the number it
// guards: written as a literal, an epoch bump can sweep both sides of
// the mutation to the same value, and the row then asserts a refusal
// against a perfectly valid document (stele#107's lesson applied to
// its own tests).
func schemaPlusOne() string {
	return fmt.Sprintf(`"schema": %d`, jsonx.Epoch+1)
}

func TestLoadRefusals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		old  string
		new  string
		want string
	}{
		{"not json at all", valid, "not json", "decode"},
		{"unknown field", `"schema": 10`, `"schema": 10, "surprise": true`, wantUnknownField},
		{"schema absent", `"schema": 10,`, ``, "schema is absent"},
		{"schema newer", `"schema": 10`, schemaPlusOne(), "not the implemented schema"},
		// The gate fires FIRST (stele#107): a schema-1 document
		// carrying the pre-#84 vocabulary this decoder no longer knows
		// must refuse as a VERSION mismatch, never incidentally as an
		// unknown field — that is the whole reason the gate exists.
		{
			"old schema with old vocabulary is a version error",
			`"schema": 10`,
			`"schema": 1, "storeVsaFromCanon": true`,
			"not the implemented schema",
		},
		{"issuer absent", `"issuer": "https://token.example.com",`, ``, "issuer"},
		{"issuer not https", `"issuer": "https://token.example.com"`, `"issuer": "http://token.example.com"`, "issuer"},
		{
			"unknown field nested",
			`"requiredConclusion": "OPEN"`,
			`"requiredConclusion": "OPEN", "surprise": 1`,
			wantUnknownField,
		},
		{
			"trust null",
			`"trust": {
    "provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"},
    "verdict": {
      "verifierWorkflow": "acme/canon/.github/workflows/verify-release.yml",
      "legacyVerdicts": [
        {"repository": "acme/lab", "tag": "v0.1.0", "signerWorkflow": "acme/signer/.github/workflows/sign.yml"}
      ]
    },
    "decision": {
      "signerWorkflow": "acme/canon/.github/workflows/publish.yml",
      "predicateType": "https://acme.example/attestations/release-decision/v1",
      "requiredConclusion": "OPEN"
    }
  }`,
			`"trust": null`,
			"trust is absent",
		},
		{
			"decision declared but its signer broken",
			`"signerWorkflow": "acme/canon/.github/workflows/publish.yml",
      "predicateType"`,
			`"signerWorkflow": "not-a-workflow",
      "predicateType"`,
			"trust.decision.signerWorkflow",
		},
		{
			"provenance absent",
			`"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"},`,
			`"provenance": null,`,
			"trust.provenance is absent",
		},
		{
			"signer workflow malformed",
			`"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}`,
			`"provenance": {"signerWorkflow": "not-a-workflow"}`,
			"trust.provenance.signerWorkflow",
		},
		{
			"verifier workflow absent",
			`"verifierWorkflow": "acme/canon/.github/workflows/verify-release.yml",`,
			``,
			"trust.verdict.verifierWorkflow must be present and owner/repo/path-to-workflow",
		},
		{
			"legacy verdict repo malformed",
			`{"repository": "acme/lab", "tag": "v0.1.0"`,
			`{"repository": "acme", "tag": "v0.1.0"`,
			"legacyVerdicts[0].repository",
		},
		{"legacy verdict tag empty", `"tag": "v0.1.0"`, `"tag": ""`, "legacyVerdicts[0].tag"},
		{
			"legacy verdict signer malformed",
			`"tag": "v0.1.0", "signerWorkflow": "acme/signer/.github/workflows/sign.yml"`,
			`"tag": "v0.1.0", "signerWorkflow": "nope"`,
			"legacyVerdicts[0].signerWorkflow",
		},
		{
			"the second legacy verdict's signer malformed",
			`"legacyVerdicts": [`,
			`"legacyVerdicts": [
        {"repository": "acme/lab", "tag": "v0.0.9", "signerWorkflow": "acme/signer/.github/workflows/sign.yml"},
        {"repository": "acme/lab", "tag": "v0.0.8", "signerWorkflow": "nope"},`,
			"trust.verdict.legacyVerdicts[1].signerWorkflow must be present and owner/repo/path-to-workflow",
		},
		{
			"decision signer malformed",
			`"signerWorkflow": "acme/canon/.github/workflows/publish.yml"`,
			`"signerWorkflow": "publish.yml"`,
			"trust.decision.signerWorkflow",
		},
		{
			"decision predicate not https",
			`"predicateType": "https://acme.example/attestations/release-decision/v1"`,
			`"predicateType": "release-decision/v1"`,
			"trust.decision.predicateType",
		},
		{
			"decision conclusion empty",
			`"requiredConclusion": "OPEN"`,
			`"requiredConclusion": ""`,
			"trust.decision.requiredConclusion",
		},
		{
			"buildTypes empty",
			`"buildTypes": {
      "https://actions.github.io/buildtypes/workflow/v1": {"externalParameterKeys": ["workflow", "inputs"]}
    }`,
			`"buildTypes": {}`,
			"build.buildTypes is absent or empty",
		},
		{
			"buildType key not a URI",
			`"https://actions.github.io/buildtypes/workflow/v1": {"externalParameterKeys"`,
			`"workflow/v1": {"externalParameterKeys"`,
			"not an https URI",
		},
		{
			"externalParameterKeys absent",
			`{"externalParameterKeys": ["workflow", "inputs"]}`,
			`{}`,
			"externalParameterKeys is absent",
		},
		{
			"resourceUri unknown placeholder",
			`"resourceUri": "pkg:github/{owner}/{repo}@v{version}"`,
			`"resourceUri": "pkg:github/{blorp}/{repo}@v{version}"`,
			"build.resourceUri carries placeholder {blorp} — it admits only {owner} {repo} {tag} {version}",
		},
		{
			"sourceRepository empty",
			`"sourceRepository": "https://github.com/{owner}/{repo}"`,
			`"sourceRepository": ""`,
			"build.sourceRepository is absent or empty",
		},
		{
			"build level malformed",
			`"targetLevel": "SLSA_BUILD_LEVEL_3"`,
			`"targetLevel": "SLSA_BUILD_L3"`,
			"build.targetLevel must be present and SLSA_<TRACK>_LEVEL_<N>",
		},
		{"runner environments absent", `,
    "runnerEnvironments": ["github-hosted"]`, ``, "build.runnerEnvironments is absent"},
		{
			"runner environments empty",
			`"runnerEnvironments": ["github-hosted"]`,
			`"runnerEnvironments": []`,
			"build.runnerEnvironments is empty — a policy admitting no runner environment admits no release",
		},
		{
			"the first runner environment entry empty",
			`"runnerEnvironments": ["github-hosted"]`,
			`"runnerEnvironments": ["", "github-hosted"]`,
			"build.runnerEnvironments[0] is empty",
		},
		{
			"a runner environment entry empty",
			`"runnerEnvironments": ["github-hosted"]`,
			`"runnerEnvironments": ["github-hosted", ""]`,
			"build.runnerEnvironments[1] is empty — a certificate stating no runner environment" +
				" is not one this list can name",
		},
		{
			"the retired runner boolean is an unknown key",
			`"runnerEnvironments": ["github-hosted"]`,
			`"runnerEnvironments": ["github-hosted"], "denySelfHostedRunners": true`,
			`unknown field "denySelfHostedRunners"`,
		},
		{
			"source identity unknown placeholder",
			`source-attest.yml@refs/heads/main"`,
			`source-attest.yml@{ref}"`,
			"source.identity carries placeholder {ref} — it admits only {owner} {repo}",
		},
		{
			"source predicate not https",
			`"provenancePredicateType": "https://acme.example/attestations/source-provenance/v1"`,
			`"provenancePredicateType": "source-provenance/v1"`,
			"source.provenancePredicateType",
		},
		{"property prefix empty", `"propertyPrefix": "ACME_SOURCE_"`, `"propertyPrefix": ""`, "source.propertyPrefix"},
		{
			"source resourceUri empty",
			`"resourceUri": "git+https://github.com/{owner}/{repo}"`,
			`"resourceUri": ""`,
			"source.resourceUri is absent or empty",
		},
		{"branches empty", `"protectedBranches": [
      {
        "name": "main",
        "notesRef": "refs/notes/commits",
        "targetLevel": "SLSA_SOURCE_LEVEL_3",
        "levels": [{"level": "SLSA_SOURCE_LEVEL_3", "requiredProperties": [
          {"name": "ACME_SOURCE_GATED", "since": "2026-08-09T16:29:06+01:00"}
        ]}],
        "legacyLeaves": [
          {"repository": "acme/canon",
           "revision": "e1ad2dde9fd24fc521b4b37453dac052e655212b",
           "reason": "pre-v2 healed fork"}
        ]
      }
    ]`, `"protectedBranches": []`, "source.protectedBranches is absent or empty"},
		{"branch name empty", `"name": "main"`, `"name": ""`, "protectedBranches[0].name"},
		{
			"branch with no notesRef", `"notesRef": "refs/notes/commits",`, ``,
			"source.protectedBranches[0].notesRef must be present and fully qualified (refs/...), with no wildcard",
		},
		{
			"branch notesRef unqualified", `"notesRef": "refs/notes/commits"`, `"notesRef": "commits"`,
			"source.protectedBranches[0].notesRef must be present and fully qualified (refs/...), with no wildcard",
		},
		{
			"branch notesRef with a wildcard", `"notesRef": "refs/notes/commits"`, `"notesRef": "refs/notes/*"`,
			"source.protectedBranches[0].notesRef must be present and fully qualified (refs/...), with no wildcard",
		},
		{
			// The one key of the shape before each branch had its own.
			"one notesRef for the whole section", `"propertyPrefix": "ACME_SOURCE_"`,
			`"propertyPrefix": "ACME_SOURCE_", "notesRef": "refs/notes/commits"`,
			`unknown field "notesRef"`,
		},
		{
			"two branches in one notes ref", `"protectedBranches": [`,
			`"protectedBranches": [` + branchEntry("stable", "refs/notes/commits") + `,`,
			`source.protectedBranches[1] names notesRef "refs/notes/commits" twice — each branch keeps its ledger in` +
				` its own notes ref`,
		},
		{
			"one branch declared twice", `"protectedBranches": [`,
			`"protectedBranches": [` + branchEntry("main", "refs/notes/chain/main") + `,`,
			`source.protectedBranches[1] names "main" twice — one branch, one entry`,
		},
		{
			// A branch declaring a target with no level claims under it
			// establishes that target from nothing, which is the same as
			// claiming it outright.
			"a branch that claims a target but establishes no level",
			`"levels": [{"level": "SLSA_SOURCE_LEVEL_3", "requiredProperties": [
          {"name": "ACME_SOURCE_GATED", "since": "2026-08-09T16:29:06+01:00"}
        ]}]`,
			`"levels": []`,
			"source.protectedBranches[0].levels is absent or empty — a level established by nothing is claimed by anything",
		},
		{
			"a level claim naming no readable level",
			`"levels": [{"level": "SLSA_SOURCE_LEVEL_3"`,
			`"levels": [{"level": "SOURCE_3"`,
			"levels[0].level",
		},
		{
			// One level, one claim: two entries for a level are two
			// property sets for one rung, and nothing decides between
			// them.
			"one level claimed twice",
			`"levels": [{"level": "SLSA_SOURCE_LEVEL_3", "requiredProperties": [
          {"name": "ACME_SOURCE_GATED", "since": "2026-08-09T16:29:06+01:00"}
        ]}]`,
			`"levels": [
          {"level": "SLSA_SOURCE_LEVEL_3", "requiredProperties": [
            {"name": "ACME_SOURCE_GATED", "since": "2026-08-09T16:29:06+01:00"}]},
          {"level": "SLSA_SOURCE_LEVEL_3", "requiredProperties": [
            {"name": "ACME_SOURCE_DCO", "since": "2026-08-09T16:29:06+01:00"}]}]`,
			"declares SLSA_SOURCE_LEVEL_3 more than once",
		},
		{
			// A required property with no name matches every property
			// and none: the join it drives is by name.
			"a required property with no name",
			`{"name": "ACME_SOURCE_GATED", "since": "2026-08-09T16:29:06+01:00"}`,
			`{"name": "", "since": "2026-08-09T16:29:06+01:00"}`,
			"source.protectedBranches[0].levels[0].requiredProperties[0].name is absent or empty",
		},
		{
			"branch level malformed",
			`"targetLevel": "SLSA_SOURCE_LEVEL_3"`,
			`"targetLevel": "LEVEL_3"`,
			"protectedBranches[0].targetLevel",
		},
		{
			"required properties empty",
			`"levels": [{"level": "SLSA_SOURCE_LEVEL_3", "requiredProperties": [
          {"name": "ACME_SOURCE_GATED", "since": "2026-08-09T16:29:06+01:00"}
        ]}]`,
			`"levels": [{"level": "SLSA_SOURCE_LEVEL_3", "requiredProperties": []}]`,
			"source.protectedBranches[0].levels[0].requiredProperties is absent or empty" +
				" — a level required by nothing is claimed by anything",
		},
		{
			"property outside prefix",
			`"name": "ACME_SOURCE_GATED"`,
			`"name": "OTHER_GATED"`,
			"must carry the property prefix",
		},
		{
			"since absent",
			`"name": "ACME_SOURCE_GATED", "since": "2026-08-09T16:29:06+01:00"`,
			`"name": "ACME_SOURCE_GATED"`,
			"since is absent",
		},
		{"since not rfc3339", `"since": "2026-08-09T16:29:06+01:00"`, `"since": "9 Aug 2026"`, "not RFC 3339"},
		{"healed continuity absent", `"healedContinuity": true,`, ``, "healedContinuity is absent"},
		{
			"underclaim level malformed",
			`"underclaimLevel": "SLSA_SOURCE_LEVEL_2"`,
			`"underclaimLevel": "two"`,
			"source.underclaimLevel",
		},
		{
			"leaf repo malformed",
			`{"repository": "acme/canon",`,
			`{"repository": "canon",`,
			"source.protectedBranches[0].legacyLeaves[0].repository must be owner/repo",
		},
		{
			// Where a leaf named no branch: it is a member of one branch's
			// ledger, so it is stated inside that branch's entry.
			"legacy leaves for the whole section",
			`"healedContinuity": true,`,
			`"healedContinuity": true, "legacyLeaves": [],`,
			`unknown field "legacyLeaves"`,
		},
		{
			"leaf revision abbreviated",
			`"revision": "e1ad2dde9fd24fc521b4b37453dac052e655212b"`,
			`"revision": "e1ad2dde"`,
			"full 40-hex",
		},
		{"leaf reason empty", `"reason": "pre-v2 healed fork"`, `"reason": ""`, "legacyLeaves[0].reason"},
		{
			"legacy identity absent inside its block",
			`"propertyPrefix": "ACME_SOURCE_"`,
			`"legacyIdentity": {}, "propertyPrefix": "ACME_SOURCE_"`,
			"source.legacyIdentity.identity is absent or empty",
		},
		{
			"legacy identity empty",
			`"propertyPrefix": "ACME_SOURCE_"`,
			`"legacyIdentity": {"identity": ""}, "propertyPrefix": "ACME_SOURCE_"`,
			"source.legacyIdentity.identity is absent or empty",
		},
		{
			"legacy identity unknown placeholder",
			`"propertyPrefix": "ACME_SOURCE_"`,
			`"legacyIdentity": {"identity": "https://github.com/{owner}/{repo}/old.yml@{ref}"},` +
				` "propertyPrefix": "ACME_SOURCE_"`,
			"source.legacyIdentity.identity carries placeholder {ref} — it admits only {owner} {repo}",
		},
		{
			"legacy identity is the current identity",
			`"propertyPrefix": "ACME_SOURCE_"`,
			`"legacyIdentity": {"identity": "https://github.com/{owner}/{repo}` +
				`/.github/workflows/source-attest.yml@refs/heads/main"},` +
				` "propertyPrefix": "ACME_SOURCE_"`,
			"source.legacyIdentity.identity is source.identity — a change to the same signer changes nothing",
		},
		{
			"legacy until not RFC 3339",
			`"propertyPrefix": "ACME_SOURCE_"`,
			`"legacyIdentity": {"identity": "https://github.com/{owner}/{repo}/old.yml@refs/heads/main",` +
				` "until": "2026-11-17"}, "propertyPrefix": "ACME_SOURCE_"`,
			`source.legacyIdentity.until "2026-11-17" is not an RFC 3339 instant`,
		},
		{
			"legacy identity unknown field",
			`"propertyPrefix": "ACME_SOURCE_"`,
			`"legacyIdentity": {"identity": "https://github.com/{owner}/{repo}/old.yml@refs/heads/main",` +
				` "from": "2026-11-17T00:00:00Z"}, "propertyPrefix": "ACME_SOURCE_"`,
			wantUnknownField,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			doc := tt.new
			if tt.old != valid {
				doc = mutate(t, tt.old, tt.new)
			}

			_, err := policyfile.Load([]byte(doc))
			if err == nil {
				t.Fatal("Load accepted a document it must refuse")
			}

			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Load error = %q, want it to name %q", err, tt.want)
			}
		})
	}
}

// TestLoadEmptyExternalParameterKeys pins the nil/empty distinction:
// an explicit empty list is the reject-all stance and loads clean.
func TestLoadEmptyExternalParameterKeys(t *testing.T) {
	t.Parallel()

	doc := mutate(t, `{"externalParameterKeys": ["workflow", "inputs"]}`, `{"externalParameterKeys": []}`)

	p, err := policyfile.Load([]byte(doc))
	if err != nil {
		t.Fatalf("Load(empty externalParameterKeys) = %v", err)
	}

	keys := p.Build.BuildTypes["https://actions.github.io/buildtypes/workflow/v1"].ExternalParameterKeys
	if keys == nil || len(keys) != 0 {
		t.Errorf("ExternalParameterKeys = %v, want present and empty", keys)
	}
}

// TestLoadTrailingData pins the one-document rule end to end.
func TestLoadTrailingData(t *testing.T) {
	t.Parallel()

	if _, err := policyfile.Load([]byte(valid + "{}")); err == nil {
		t.Fatal("Load accepted trailing data")
	}
}

// The enrichment obligation: absent means it does not exist, declared
// means every field of it. The identity it is proved under is another
// section's, so that rule is the document's (internal/policyfile).
func TestEnrichmentSection(t *testing.T) {
	t.Parallel()

	// declare splices one enrichment object into the valid document's
	// build section — one source of policy truth, mutated per row.
	declare := func(section string) string {
		return strings.Replace(valid, `"runnerEnvironments": ["github-hosted"]`,
			`"runnerEnvironments": ["github-hosted"],
    "enrichment": `+section, 1)
	}

	const good = `{
      "predicateType": "https://acme.example/attestations/build-enrichment/v1",
      "required": ["toolbelt-lock"],
      "permitted": ["Cargo.lock"]
    }`

	tests := []struct {
		name string
		doc  string
		want string
	}{
		{
			name: "a whole declaration loads",
			doc:  declare(good),
		},
		{
			name: "permitted may be absent: the required names are then the whole set",
			doc: declare(`{
      "predicateType": "https://acme.example/attestations/build-enrichment/v1",
      "required": ["toolbelt-lock"]
    }`),
		},
		{
			name: "a predicate type that is not a URI",
			doc: declare(`{
      "predicateType": "build-enrichment/v1",
      "required": ["toolbelt-lock"]
    }`),
			want: "predicateType must be present and an https URI",
		},
		{
			name: "an obligation requiring nothing",
			doc: declare(`{
      "predicateType": "https://acme.example/attestations/build-enrichment/v1",
      "required": []
    }`),
			want: "an obligation requiring nothing is not an obligation",
		},
		{
			name: "an empty dependency name",
			doc: declare(`{
      "predicateType": "https://acme.example/attestations/build-enrichment/v1",
      "required": ["toolbelt-lock", ""]
    }`),
			want: "empty dependency name",
		},
		{
			name: "a name that is both required and permitted",
			doc: declare(`{
      "predicateType": "https://acme.example/attestations/build-enrichment/v1",
      "required": ["toolbelt-lock"],
      "permitted": ["toolbelt-lock"]
    }`),
			want: "one closed set",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p, err := policyfile.Load([]byte(tc.doc))

			if tc.want == "" {
				if err != nil {
					t.Fatalf("Load = %v, want the declaration accepted", err)
				}

				if p.Build.Enrichment == nil || len(p.Build.Enrichment.Required) == 0 {
					t.Fatalf("build.enrichment = %+v, want the declaration decoded", p.Build.Enrichment)
				}

				return
			}

			if err == nil {
				t.Fatalf("Load accepted %s", tc.name)
			}

			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want it to name %q", err, tc.want)
			}
		})
	}
}

// The claims table is an obligation like every other section: absent
// means the org does not derive claims with this tool. Declared, it
// is validated, and the cross-check that gives the section its reason
// to exist fires — a property a branch REQUIRES but the table cannot
// derive is unclaimable, so that branch could never reach its target
// level. Today that is a silent permanent under-claim spread across a
// policy file, an org doc and a shell script; here it refuses at
// load.
func TestLoadClaimsTable(t *testing.T) {
	t.Parallel()

	const declared = `"protectedBranches": [`

	// withClaims splices a claims table beside the branch that
	// requires ACME_SOURCE_GATED.
	withClaims := func(t *testing.T, table string) string {
		t.Helper()

		return mutate(t, declared, `"claims": `+table+`,
    `+declared)
	}

	gatedMatcher := `{"properties": [{"name": "ACME_SOURCE_GATED", "scope": "branchRules",
	  "match": {"$contains": [{"type": "required_status_checks"}]}}]}`

	t.Run("a table deriving every required property loads", func(t *testing.T) {
		t.Parallel()

		p, err := policyfile.Load([]byte(withClaims(t, gatedMatcher)))
		if err != nil {
			t.Fatalf("Load = %v", err)
		}

		if p.Source.Claims == nil || !p.Source.Claims.Declares("ACME_SOURCE_GATED") {
			t.Fatal("the claims table did not survive the load")
		}
	})

	t.Run("an absent table is an undeclared obligation, not an error", func(t *testing.T) {
		t.Parallel()

		p, err := policyfile.Load([]byte(valid))
		if err != nil {
			t.Fatalf("Load = %v", err)
		}

		if p.Source.Claims != nil {
			t.Fatal("a table appeared from nowhere")
		}
	})

	tests := []struct {
		name  string
		table string
		want  string
	}{
		{
			"a required property the table cannot derive",
			`{"properties": [{"name": "ACME_SOURCE_OTHER", "scope": "branchRules",
			  "match": {"$contains": [{"type": "deletion"}]}}]}`,
			"could never reach SLSA_SOURCE_LEVEL_3",
		},
		{
			"the table's own validation runs at load",
			`{"properties": [{"name": "ACME_SOURCE_GATED", "scope": "branchRules"}]}`,
			"source.claims.properties[ACME_SOURCE_GATED] is rules-scoped but declares no match",
		},
		{
			"a matcher outside the language",
			`{"properties": [{"name": "ACME_SOURCE_GATED", "scope": "branchRules",
			  "match": {"$regex": "ci"}}]}`,
			"reserved operator namespace",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := policyfile.Load([]byte(withClaims(t, tt.table)))
			if err == nil {
				t.Fatalf("Load = nil error, want %q", tt.want)
			}

			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load = %v, want it to mention %q", err, tt.want)
			}
		})
	}
}

// An absent section is no obligation at all — the declared-obligation
// principle, which a minimal adopter depends on.
func TestEnrichmentAbsent(t *testing.T) {
	t.Parallel()

	p, err := policyfile.Load([]byte(valid))
	if err != nil {
		t.Fatalf("Load = %v", err)
	}

	if p.Build.Enrichment != nil {
		t.Errorf("build.enrichment = %+v, want nil when undeclared", p.Build.Enrichment)
	}
}

// TestLoadSectionsAbsent: every section but trust.provenance is an
// obligation an org may not have, and a policy without it loads.
func TestLoadSectionsAbsent(t *testing.T) {
	t.Parallel()

	const provenance = `{"schema": %d, "issuer": "https://token.example.com",
  "trust": {"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}}}`

	p, err := policyfile.Load(fmt.Appendf(nil, provenance, jsonx.Epoch))
	if err != nil {
		t.Fatalf("Load = %v, want provenance alone to be a policy", err)
	}

	if p.Trust.Verdict != nil || p.Trust.Decision != nil || p.Build != nil || p.Source != nil {
		t.Errorf("Load = %+v, want every undeclared section absent", p)
	}
}

// TestEnrichmentNames: a claim must carry the required names and may
// carry the permitted ones; any other name is outside the closed set.
func TestEnrichmentNames(t *testing.T) {
	t.Parallel()

	e := policy.Enrichment{Required: []string{"toolbelt-lock"}, Permitted: []string{"Cargo.lock"}}

	for name, want := range map[string]struct{ requires, permits bool }{
		"toolbelt-lock": {requires: true, permits: true},
		"Cargo.lock":    {permits: true},
		"go.sum":        {},
	} {
		if e.Requires(name) != want.requires || e.Permits(name) != want.permits {
			t.Errorf("%s: Requires = %t, Permits = %t; want %t, %t",
				name, e.Requires(name), e.Permits(name), want.requires, want.permits)
		}
	}
}

// TestLoadLegacyIdentity: the optional earlier signing identity loads
// with and without its until, and UntilTime reads what was declared.
func TestLoadLegacyIdentity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		block     string
		wantUntil string
	}{
		{"absent", ``, ""},
		{
			"identity alone",
			`"legacyIdentity": {"identity": "https://github.com/{owner}/{repo}/old.yml@refs/heads/main"}, `,
			"",
		},
		{
			"identity and until",
			`"legacyIdentity": {"identity": "https://github.com/{owner}/{repo}/old.yml@refs/heads/main",` +
				` "until": "2026-11-17T12:00:00Z"}, `,
			"2026-11-17T12:00:00Z",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			doc := mutate(t, `"propertyPrefix": "ACME_SOURCE_"`, tt.block+`"propertyPrefix": "ACME_SOURCE_"`)

			p, err := policyfile.Load([]byte(doc))
			if err != nil {
				t.Fatalf("Load = %v", err)
			}

			l := p.Source.LegacyIdentity
			if tt.block == "" {
				if l != nil {
					t.Fatalf("LegacyIdentity = %+v, want absent", l)
				}

				return
			}

			at, ok := l.UntilTime()
			switch {
			case tt.wantUntil == "" && ok:
				t.Errorf("UntilTime = %v, true; want none declared", at)
			case tt.wantUntil != "" && (!ok || at.Format(time.RFC3339) != tt.wantUntil):
				t.Errorf("UntilTime = %v, %v; want %s", at, ok, tt.wantUntil)
			}
		})
	}
}

// TestLegacyUntilTimeUnvalidated: a hand-built value that never
// passed Load reads its declared until as the zero instant — every
// signing is after it, so skipping validation refuses, never widens.
func TestLegacyUntilTimeUnvalidated(t *testing.T) {
	t.Parallel()

	declared := "2026-11-17T12:00:00Z"
	if at, ok := (&policy.LegacyIdentity{Until: &declared}).UntilTime(); !ok || !at.IsZero() {
		t.Errorf("UntilTime = %v, %v; want the zero instant, true", at, ok)
	}
}

// TestBranchIsItsFullRef: a protected branch is found by its whole ref,
// so two branches that end alike are two branches, and a ref no entry
// names is refused with the ones the policy declares.
func TestBranchIsItsFullRef(t *testing.T) {
	t.Parallel()

	d, err := policyfile.Load([]byte(mutate(t, `"protectedBranches": [`, `"protectedBranches": [`+
		branchEntry("release/1.x", "refs/notes/chain/release-1.x")+`,`+
		branchEntry("hotfix/1.x", "refs/notes/chain/hotfix-1.x")+`,`)))
	if err != nil {
		t.Fatalf("Load = %v", err)
	}

	const declared = " is not a protected branch — source.protectedBranches declares " +
		"refs/heads/release/1.x, refs/heads/hotfix/1.x, refs/heads/main"

	for _, tt := range []struct{ ref, notesRef, refused string }{
		{ref: "refs/heads/release/1.x", notesRef: "refs/notes/chain/release-1.x"},
		{ref: "refs/heads/hotfix/1.x", notesRef: "refs/notes/chain/hotfix-1.x"},
		{ref: "refs/heads/main", notesRef: "refs/notes/commits"},
		{ref: "refs/heads/1.x", refused: `policy: "refs/heads/1.x"` + declared},
		{ref: "refs/sa/main", refused: `policy: "refs/sa/main"` + declared},
		{ref: "main", refused: `policy: "main"` + declared},
		{ref: "", refused: `policy: ""` + declared},
	} {
		t.Run(tt.ref, func(t *testing.T) {
			t.Parallel()

			b, err := d.Source.Branch(tt.ref)
			if tt.refused != "" {
				if err == nil || b != nil || err.Error() != tt.refused {
					t.Fatalf("Branch = %v, %v, want %q", b, err, tt.refused)
				}

				return
			}

			if err != nil || b.Ref() != tt.ref || *b.NotesRef != tt.notesRef {
				t.Fatalf("Branch = %+v, %v, want the entry for %s with the ledger %s", b, err, tt.ref, tt.notesRef)
			}
		})
	}
}

// wrongAt is a document holding one value, a number, at a dotted path.
// A segment 0 is a list's first entry; no field the policy takes is a
// number.
func wrongAt(path string) string {
	doc := "3"

	segments := strings.Split(path, ".")
	for _, segment := range slices.Backward(segments) {
		if segment == "0" {
			doc = "[" + doc + "]"
		} else {
			doc = `{"` + segment + `": ` + doc + "}"
		}
	}

	return fmt.Sprintf(`{"schema": %d, `, jsonx.Epoch) + strings.TrimPrefix(doc, "{")
}

// TestLoadWrongTypes: a value of the wrong type is refused by the path
// the document spells its field with.
func TestLoadWrongTypes(t *testing.T) {
	t.Parallel()

	const branch = "source.protectedBranches.0."

	for _, path := range []string{
		"slsaRootsOfTrust.0.attesterId",
		"slsaRootsOfTrust.0.maxLevels",
		"trust.provenance",
		"trust.provenance.signerWorkflow",
		"trust.verdict",
		"trust.verdict.verifierWorkflow",
		"trust.verdict.legacyVerdicts",
		"trust.verdict.legacyVerdicts.0.repository",
		"trust.verdict.legacyVerdicts.0.tag",
		"trust.verdict.legacyVerdicts.0.signerWorkflow",
		"trust.decision",
		"trust.decision.signerWorkflow",
		"trust.decision.predicateType",
		"trust.decision.requiredConclusion",
		"build.buildTypes",
		"build.buildTypes.x.externalParameterKeys",
		"build.resourceUri",
		"build.sourceRepository",
		"build.targetLevel",
		"build.runnerEnvironments",
		"build.enrichment",
		"build.enrichment.predicateType",
		"build.enrichment.required",
		"build.enrichment.permitted",
		"source.identity",
		"source.legacyIdentity",
		"source.legacyIdentity.identity",
		"source.legacyIdentity.until",
		"source.provenancePredicateType",
		"source.propertyPrefix",
		"source.resourceUri",
		"source.protectedBranches",
		"source.healedContinuity",
		"source.underclaimLevel",
		"source.claims",
		branch + "name",
		branch + "notesRef",
		branch + "targetLevel",
		branch + "levels",
		branch + "levels.0.level",
		branch + "levels.0.requiredProperties",
		branch + "levels.0.requiredProperties.0.name",
		branch + "levels.0.requiredProperties.0.since",
		branch + "levels.0.requiredProperties.0.evaluator",
		branch + "legacyLeaves",
		branch + "legacyLeaves.0.repository",
		branch + "legacyLeaves.0.revision",
		branch + "legacyLeaves.0.reason",
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()

			want := "cannot unmarshal number into Go struct field Document." + path + " of type"

			_, err := policyfile.Load([]byte(wrongAt(path)))
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("Load = %v, want it to name %q", err, want)
			}
		})
	}
}
