package assert_test

import (
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
)

// inventoryPolicy is a minimal policy whose one class, "x",
// carries the given extra members — its assetPrefixes and inventory.
func inventoryPolicy(members string) string {
	return `{` + minimalMembers + `, "evidence": {"sbomSuffix": ".spdx.json", "checksums": "c.txt",
	  "umbrellaBundle": "u.jsonl", "manifestAsset": "m.json",
	  "classes": {"x": {"bundles": ["a.intoto.jsonl"]` + members + `}}}}`
}

const plannedPrefix = `, "assetPrefixes": [{"prefix": "sbom-x-", "planned": true}]`

// TestInventoryDeclarations: every kind with exactly its parameters
// loads, and every guard refuses by name.
func TestInventoryDeclarations(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		members string
		want    string // "" loads
	}{
		{name: "binaries", members: `, "inventory": {"kind": "binaries"}`},
		{name: "none", members: `, "inventory": {"kind": "none"}`},
		{name: "planned, with a planned prefix", members: plannedPrefix + `, "inventory": {"kind": "planned"}`},
		{name: "planned, with none", members: `, "inventory": {"kind": "planned"}`},
		{name: "crates", members: plannedPrefix + `, "inventory": {"kind": "crates", "artifactSuffix": "-src"}`},
		{
			name: "variants",
			members: plannedPrefix + `, "inventory": {"kind": "variants", "artifact": "{package}_v{variant}",` +
				` "features": ["v{variant}"], "noDefaultFeatures": false}`,
		},
		{
			name: "variants built with no features",
			members: plannedPrefix + `, "inventory": {"kind": "variants", "artifact": "{package}-{variant}",` +
				` "features": [], "noDefaultFeatures": true}`,
		},
		{name: "no kind", members: `, "inventory": {}`, want: "evidence.classes.x.inventory.kind is absent or empty"},
		{
			name:    "an empty kind",
			members: `, "inventory": {"kind": ""}`,
			want:    "evidence.classes.x.inventory.kind is absent or empty",
		},
		// A value of the wrong type is refused by the name the document
		// spells its field with.
		{
			name:    "a number for kind",
			members: `, "inventory": {"kind": 3}`,
			want:    "Go struct field Document.evidence.classes.x.inventory.kind of type",
		},
		{
			name:    "a number for artifactSuffix",
			members: `, "inventory": {"artifactSuffix": 3}`,
			want:    "Go struct field Document.evidence.classes.x.inventory.artifactSuffix of type",
		},
		{
			name:    "a number for artifact",
			members: `, "inventory": {"artifact": 3}`,
			want:    "Go struct field Document.evidence.classes.x.inventory.artifact of type",
		},
		{
			name:    "a number for features",
			members: `, "inventory": {"features": 3}`,
			want:    "Go struct field Document.evidence.classes.x.inventory.features of type",
		},
		{
			name:    "a number for noDefaultFeatures",
			members: `, "inventory": {"noDefaultFeatures": 3}`,
			want:    "Go struct field Document.evidence.classes.x.inventory.noDefaultFeatures of type",
		},
		{
			name:    "an unknown kind",
			members: `, "inventory": {"kind": "wheels"}`,
			want:    `evidence.classes.x.inventory.kind "wheels" is not an inventory kind this stele implements`,
		},
		{
			name:    "a parameter the kind does not read",
			members: `, "inventory": {"kind": "binaries", "artifactSuffix": "-crate"}`,
			want:    "evidence.classes.x.inventory.artifactSuffix is declared but the binaries kind does not read it",
		},
		{
			name:    "a missing parameter",
			members: plannedPrefix + `, "inventory": {"kind": "crates"}`,
			want:    "evidence.classes.x.inventory.artifactSuffix is absent — the crates kind requires it",
		},
		{
			name: "variants missing noDefaultFeatures",
			members: plannedPrefix + `, "inventory": {"kind": "variants", "artifact": "{package}-{variant}",` +
				` "features": ["{variant}"]}`,
			want: "evidence.classes.x.inventory.noDefaultFeatures is absent — the variants kind requires it",
		},
		{
			name:    "an unknown parameter",
			members: `, "inventory": {"kind": "none", "prefix": "x"}`,
			want:    "unknown field",
		},
		{
			name: "a kind owing no plan beside two planned prefixes",
			members: `, "assetPrefixes": [{"prefix": "sbom-a-", "planned": true}, {"prefix": "sbom-b-", "planned": true}],` +
				` "inventory": {"kind": "none"}`,
			want: `evidence.classes.x.inventory.kind "none" owes no plan, but the class declares planned prefixes` +
				` (sbom-a-, sbom-b-)`,
		},
		{
			name:    "a kind owing no plan beside planned prefixes",
			members: plannedPrefix + `, "inventory": {"kind": "none"}`,
			want:    `evidence.classes.x.inventory.kind "none" owes no plan, but the class declares planned prefixes (sbom-x-)`,
		},
		{
			name:    "a producing kind with no planned prefix",
			members: `, "inventory": {"kind": "crates", "artifactSuffix": "-crate"}`,
			want: `evidence.classes.x.inventory.kind "crates" writes the plan under the class's one planned prefix,` +
				` and the class declares 0`,
		},
		{
			name: "a producing kind with two planned prefixes",
			members: `, "assetPrefixes": [{"prefix": "sbom-a-", "planned": true}, {"prefix": "sbom-b-", "planned": true}],` +
				` "inventory": {"kind": "crates", "artifactSuffix": "-crate"}`,
			want: `writes the plan under the class's one planned prefix, and the class declares 2`,
		},
		{
			name:    "an empty artifact suffix",
			members: plannedPrefix + `, "inventory": {"kind": "crates", "artifactSuffix": ""}`,
			want: "evidence.classes.x.inventory.artifactSuffix is empty — a source crate's artifact must be named" +
				" apart from a binary built out of it",
		},
		{
			name: "a variants template naming no variant",
			members: plannedPrefix + `, "inventory": {"kind": "variants", "artifact": "{package}",` +
				` "features": [], "noDefaultFeatures": true}`,
			want: `evidence.classes.x.inventory.artifact "{package}" does not name {variant}`,
		},
		{
			name: "a variants template naming no package",
			members: plannedPrefix + `, "inventory": {"kind": "variants", "artifact": "ext-{variant}",` +
				` "features": [], "noDefaultFeatures": true}`,
			want: `evidence.classes.x.inventory.artifact "ext-{variant}" does not name {package}`,
		},
		{
			name: "an empty feature template",
			members: plannedPrefix + `, "inventory": {"kind": "variants", "artifact": "{package}-{variant}",` +
				` "features": [""], "noDefaultFeatures": true}`,
			want: "evidence.classes.x.inventory.features[0] is empty",
		},
		{
			name: "a variants template naming a release's placeholder",
			members: plannedPrefix + `, "inventory": {"kind": "variants", "artifact": "{package}-{variant}-{tag}",` +
				` "features": [], "noDefaultFeatures": true}`,
			want: "evidence.classes.x.inventory.artifact carries placeholder {tag} — it admits only {package} {variant}",
		},
		{
			name: "a feature template naming a stranger",
			members: plannedPrefix + `, "inventory": {"kind": "variants", "artifact": "{package}-{variant}",` +
				` "features": ["pg{major}"], "noDefaultFeatures": true}`,
			want: "evidence.classes.x.inventory.features[0] carries placeholder {major} — it admits only {variant}",
		},
		{
			name: "a stranger in the second feature template",
			members: plannedPrefix + `, "inventory": {"kind": "variants", "artifact": "{package}-{variant}",` +
				` "features": ["pg{variant}", "pg{major}"], "noDefaultFeatures": true}`,
			want: "evidence.classes.x.inventory.features[1] carries placeholder {major} — it admits only {variant}",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := loadPolicy(inventoryPolicy(tt.members))

			if tt.want == "" {
				if err != nil {
					t.Fatalf("Load = %v, want the declaration to load", err)
				}

				return
			}

			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load error = %v\nwant it to carry %q", err, tt.want)
			}
		})
	}
}

// TestInventoryKinds: which kinds plan an inventory, and for which of
// them stele writes the plan. A kind it does not implement does neither.
func TestInventoryKinds(t *testing.T) {
	t.Parallel()

	for kind, want := range map[assert.InventoryKind]struct{ planned, produces bool }{
		assert.InventoryBinaries: {},
		assert.InventoryNone:     {},
		assert.InventoryPlanned:  {planned: true},
		assert.InventoryCrates:   {planned: true, produces: true},
		assert.InventoryVariants: {planned: true, produces: true},
		"wheels":                 {},
	} {
		if kind.Planned() != want.planned || kind.Produces() != want.produces {
			t.Errorf("%q: Planned = %t, Produces = %t; want %t, %t",
				kind, kind.Planned(), kind.Produces(), want.planned, want.produces)
		}
	}
}

// TestInventoryTemplates: a variant renders through the declared
// templates, whatever naming shape the class chose.
func TestInventoryTemplates(t *testing.T) {
	t.Parallel()

	pol, err := loadPolicy(inventoryPolicy(plannedPrefix +
		`, "inventory": {"kind": "variants", "artifact": "{package}_v{variant}", "features": ["v{variant}", "std"],` +
		` "noDefaultFeatures": false}`))
	if err != nil {
		t.Fatal(err)
	}

	cp := pol.Evidence.Classes["x"]
	inv := cp.Inventory

	if got := inv.VariantArtifact("mod", "3"); got != "mod_v3" {
		t.Errorf("VariantArtifact = %q", got)
	}

	if got := strings.Join(inv.VariantFeatures("3"), ","); got != "v3,std" {
		t.Errorf("VariantFeatures = %q", got)
	}

	if cp.PlannedPrefix() != "sbom-x-" || !inv.Kind.Produces() || !inv.Kind.Planned() {
		t.Errorf("PlannedPrefix = %q, Produces = %v, Planned = %v", cp.PlannedPrefix(), inv.Kind.Produces(),
			inv.Kind.Planned())
	}

	for kind, planned := range map[assert.InventoryKind]bool{
		assert.InventoryBinaries: false, assert.InventoryNone: false, assert.InventoryPlanned: true,
		assert.InventoryCrates: true, assert.InventoryVariants: true,
	} {
		if kind.Planned() != planned {
			t.Errorf("%s.Planned() = %v", kind, kind.Planned())
		}
	}
}
