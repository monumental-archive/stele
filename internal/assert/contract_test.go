// The contract: one release's own evidence manifest, read through the
// one reader, and what the policy asks of the classes it declares.

package assert_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/evidence"
	"github.com/monumental-archive/stele/internal/verify"
)

// manifestOf is a manifest document at the given schema and verdict
// layout, over the given entries.
func manifestOf(schema int, storeVSA bool, entries ...string) string {
	return `{"schema": ` + strconv.Itoa(schema) + `, "classes": ["oci-image"], "storeVsa": ` +
		strconv.FormatBool(storeVSA) + `, "machineryVersion": "9.9.9", "entries": [` + strings.Join(entries, ", ") + `]}`
}

func TestContract(t *testing.T) {
	t.Parallel()

	ev := loadTestPolicy(t).Evidence

	f := completeRelease()
	f.assetBytes["widget@v1.0.0"]["evidence-manifest.json"] = manifestOf(evidence.Schema, true,
		manifestEntry("widget-x86_64.tar.gz", "build-subject", "oci-image", "linux-amd64"),
		manifestEntry("ghcr.io/acme/widget", "registry-subject", "oci-image", "linux-amd64"))

	c, err := ev.Contract(t.Context(), viewOf(f, "widget"))
	if err != nil {
		t.Fatalf("Contract = %v", err)
	}

	if strings.Join(c.Classes, " ") != "oci-image" ||
		c.ArtifactClasses["widget-x86_64.tar.gz"] != "oci-image" || c.ArtifactClasses["ghcr.io/acme/widget"] != "oci-image" ||
		len(c.Pins) != 1 || c.Pins["widget-x86_64.tar.gz"] == "" ||
		len(c.RegistrySubjects) != 1 || c.RegistrySubjects[0].Name != "ghcr.io/acme/widget" {
		t.Fatalf("contract = %+v", c)
	}
}

// TestContractRefusals: a manifest that is not one this build reads is
// an error naming why.
func TestContractRefusals(t *testing.T) {
	t.Parallel()

	subject := manifestEntry("a.tar.gz", "build-subject", "oci-image", "linux-amd64")

	for _, tt := range []struct{ name, doc, want string }{
		{
			"a manifest in an older schema", manifestOf(evidence.Schema-1, true, subject),
			"schema 4 is not the implemented schema 5",
		},
		{
			"a manifest whose verdicts are release assets", manifestOf(evidence.Schema, false, subject),
			"storeVsa is false",
		},
		{"a manifest listing nothing", manifestOf(evidence.Schema, true), "entries is required"},
		{
			"an entry typed outside the vocabulary",
			manifestOf(evidence.Schema, true, manifestEntry("a.tar.gz", "artefact", "", "")),
			`type "artefact" is none of`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := completeRelease()
			f.assetBytes["widget@v1.0.0"]["evidence-manifest.json"] = tt.doc

			c, err := loadTestPolicy(t).Evidence.Contract(t.Context(), viewOf(f, "widget"))
			if c != nil || err == nil || !strings.HasPrefix(err.Error(), "assert: manifest of acme/widget@v1.0.0: ") ||
				!strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Contract = %+v, %v, want %q", c, err, tt.want)
			}
		})
	}
}

// The policy the plan derivation is measured against: two classes
// bearing planned inventories, one of them with an unplanned prefix
// obligation beside its planned one, and one bearing none at all.
const plannedPolicyJSON = `{
  "issuer": "https://token.example.com",
  "trust": {"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}},
  "evidence": {
    "sbomSuffix": ".spdx.json",
    "checksums": "checksums.txt",
    "umbrellaBundle": "attestations.intoto.jsonl",
    "manifestAsset": "evidence-manifest.json",
    "classes": {
      "oci-image": {"bundles": ["attestations-image.intoto.jsonl"]},
      "wasm-npm": {
        "bundles": ["attestations-npm.intoto.jsonl"],
        "assetPrefixes": [{"prefix": "sbom-npm-", "planned": true}]
      },
      "pgrx-extension": {
        "bundles": ["attestations-extensions.intoto.jsonl"],
        "assetPrefixes": [
          {"prefix": "attestations-extimg-pg"},
          {"prefix": "sbom-pgrx-", "planned": true}
        ]
      }
    }
  }
}`

// TestPlannedInventories pins the decision's denominator (stele#158):
// what a release planned is recovered from the planned obligations of
// the classes it declared.
func TestPlannedInventories(t *testing.T) {
	t.Parallel()

	pol, err := loadPolicy(plannedPolicyJSON)
	if err != nil {
		t.Fatalf("policy: %v", err)
	}

	sboms := []verify.Subject{
		{Name: "sbom-npm-widget-wasm-1.0.0.spdx.json", SHA256: subjectDigest},
		{Name: "sbom-pgrx-widget-pg17-1.0.0.spdx.json", SHA256: subjectDigest},
		{Name: "widget-1.0.0.spdx.json", SHA256: subjectDigest},
		{Name: "widget-1.0.0-image.spdx.json", SHA256: subjectDigest},
	}

	tests := []struct {
		name    string
		classes []string
		want    []string
	}{
		{
			"every planned inventory, and neither the view nor the image",
			[]string{"wasm-npm", "pgrx-extension"},
			[]string{"sbom-npm-widget-wasm-1.0.0.spdx.json", "sbom-pgrx-widget-pg17-1.0.0.spdx.json"},
		},
		{
			"a class the release did not declare claims no document",
			[]string{"wasm-npm"},
			[]string{"sbom-npm-widget-wasm-1.0.0.spdx.json"},
		},
		{
			"a class carrying no planned obligation plans nothing",
			[]string{"oci-image"},
			nil,
		},
		{
			"a class no policy declares owes nothing derivable here",
			[]string{"source-archive"},
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := pol.Evidence.PlannedInventories(&assert.Contract{Classes: tt.classes}, sboms)

			names := make([]string, 0, len(got))
			for _, s := range got {
				names = append(names, s.Name)
			}

			if strings.Join(names, ",") != strings.Join(tt.want, ",") {
				t.Errorf("PlannedInventories = %v, want %v", names, tt.want)
			}
		})
	}
}
