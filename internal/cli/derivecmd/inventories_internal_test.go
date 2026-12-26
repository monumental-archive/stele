// The `derive inventories` table (stele#396): each class-combination
// refusal, a missing Postgres major, a manifest with no plan, an empty
// binaries directory, the dependency-graph path on the recorded
// response, and each path's success — every refusal asserted by its
// message. Each refusal the canon's shell printed keeps its meaning;
// the shell's message is quoted beside the row where it differs.

package derivecmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cargo"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/jsonx"
)

const inventoriesPolicy = `{
  "issuer": "https://token.example.com",
  "trust": {"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}},
  "evidence": {
    "sbomSuffix": ".spdx.json",
    "checksums": "checksums.txt",
    "umbrellaBundle": "attestations.intoto.jsonl",
    "manifestAsset": "evidence-manifest.json",
    "classes": {
      "rust-crate": {
        "bundles": ["attestations-crates.intoto.jsonl"],
        "assetPrefixes": [{"prefix": "sbom-cargo-", "planned": true}],
        "inventory": {"kind": "crates", "artifactSuffix": "-crate"}
      },
      "pgrx-extension": {
        "bundles": ["attestations-extensions.intoto.jsonl"],
        "assetPrefixes": [{"prefix": "sbom-pgrx-", "planned": true}],
        "inventory": {"kind": "variants", "artifact": "{package}-pg{variant}", "features": ["pg{variant}"],
          "noDefaultFeatures": true}
      },
      "go-binary": {"bundles": ["attestations-binaries.intoto.jsonl"], "inventory": {"kind": "binaries"}},
      "oci-image": {"bundles": ["attestations-image.intoto.jsonl"], "inventory": {"kind": "none"}},
      "source-archive": {"bundles": ["attestations-source.intoto.jsonl"], "inventory": {"kind": "planned"}},
      "wasm-npm": {"bundles": ["attestations-npm.intoto.jsonl"]},
      "lua-module": {
        "bundles": ["attestations-lua.intoto.jsonl"],
        "assetPrefixes": [{"prefix": "inv-lua-", "planned": true}],
        "inventory": {"kind": "variants", "artifact": "{package}_lua{variant}", "features": ["lua{variant}"],
          "noDefaultFeatures": false}
      },
      "firmware": {"bundles": ["attestations-fw.intoto.jsonl"], "inventory": {"kind": "binaries"}}
    }
  }
}`

// edtfMetadata is one workspace holding the crate and the extension,
// both resolving to one registry dependency.
const edtfMetadata = `{"packages": [
  {"id": "edtf 0.4.2 (path+file:///w/edtf)", "name": "edtf", "version": "0.4.2", "source": ""},
  {"id": "pg_edtf 0.4.2 (path+file:///w/pg)", "name": "pg_edtf", "version": "0.4.2", "source": ""},
  {"id": "chrono 0.4.38 (registry+x)", "name": "chrono", "version": "0.4.38", "source": "registry+x"}],
 "resolve": {"nodes": [
  {"id": "edtf 0.4.2 (path+file:///w/edtf)",
   "deps": [{"pkg": "chrono 0.4.38 (registry+x)", "dep_kinds": [{"kind": ""}]}]},
  {"id": "pg_edtf 0.4.2 (path+file:///w/pg)",
   "deps": [{"pkg": "chrono 0.4.38 (registry+x)", "dep_kinds": [{"kind": ""}]}]},
  {"id": "chrono 0.4.38 (registry+x)", "deps": []}]}}`

const (
	cratePlan = `[{"class": "rust-crate", "doc": "sbom-cargo-edtf-crate", "artifact": "edtf-crate",` +
		` "params": {"cargoPackage": "edtf"}}]`
	extPlan16 = `[{"class": "pgrx-extension", "doc": "sbom-pgrx-pg_edtf-pg16", "artifact": "pg_edtf-pg16",` +
		` "params": {"cargoPackage": "pg_edtf", "features": ["pg16"], "noDefaultFeatures": true}}]`
	extPlan17 = `[{"class": "pgrx-extension", "doc": "sbom-pgrx-pg_edtf-pg17", "artifact": "pg_edtf-pg17",` +
		` "params": {"cargoPackage": "pg_edtf", "features": ["pg17"], "noDefaultFeatures": true}}]`
)

// stubGraph serves the forge's dependency-graph export.
type stubGraph struct {
	body []byte
	err  error
}

func (s stubGraph) DependencyGraphSBOM(context.Context, string, string) ([]byte, error) {
	return s.body, s.err
}

// inventoriesWorld is an environment scripting everything the mode
// reads: the cargo resolver, the tracked manifests and the forge.
func inventoriesWorld(t *testing.T, tracked []string, graph stubGraph) *deriveEnv {
	t.Helper()

	e := newDeriveTestEnv(t)
	withResolver(e, &stubResolver{metadata: edtfMetadata})
	e.trackedManifests = func(context.Context, string) ([]string, error) { return tracked, nil }
	e.newDependencyGraph = func() dependencyGraph { return graph }

	return e
}

// planFiles writes each plan into its own leg directory, as the
// download step lays them out.
func planFiles(t *testing.T, plans ...string) []string {
	t.Helper()

	dir := t.TempDir()
	paths := make([]string, 0, len(plans))

	for i, p := range plans {
		leg := filepath.Join(dir, "sbom-plan-"+string(rune('a'+i)))
		if err := os.MkdirAll(leg, 0o750); err != nil {
			t.Fatal(err)
		}

		path := filepath.Join(leg, "plan.json")
		if err := os.WriteFile(path, []byte(p), command.OwnerRW); err != nil {
			t.Fatal(err)
		}

		paths = append(paths, path)
	}

	return paths
}

// inventoriesArgsFor is a release of acme/edtf 0.4.2.
func inventoriesArgsFor(t *testing.T, classes, outDir string, extra ...string) []string {
	t.Helper()

	return append([]string{
		"derive", "inventories", "--policy", writeInventoryPlanPolicy(t, inventoriesPolicy),
		"--classes", classes, "--repo", "acme/edtf", "--version", "0.4.2",
		"--created", "2026-11-17T12:00:00Z", "--tree", "/w", "--out-dir", outDir,
	}, extra...)
}

// withPlans adds the judgment's inputs and the plan files.
func withPlans(evidence string, plans []string) []string {
	return append([]string{"--evidence-classes", evidence}, plans...)
}

// TestDeriveInventoriesFromPlans: the judged set derives one document
// per entry and the view folded from them; the list names the
// per-artifact documents and never the view. The pg16 plan arrives
// twice, as both arches of one major state it: the derivation iterates
// the set the judgment collapsed (stele#151), so it derives once — a
// second reading of the raw plans would derive it twice and the view
// would refuse two documents describing one artifact.
func TestDeriveInventoriesFromPlans(t *testing.T) {
	e := inventoriesWorld(t, nil, stubGraph{})

	out := t.TempDir()
	args := inventoriesArgsFor(t, "rust-crate,pgrx-extension", out, append([]string{"--variants", "16,17"},
		withPlans("rust-crate,pgrx-extension", planFiles(t, cratePlan, extPlan16, extPlan17, extPlan16))...)...)

	got := e.ran(t, args)
	if got.Code != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got.Code, got.Stderr)
	}

	want := `["sbom-cargo-edtf-crate-0.4.2.spdx.json","sbom-pgrx-pg_edtf-pg16-0.4.2.spdx.json",` +
		`"sbom-pgrx-pg_edtf-pg17-0.4.2.spdx.json"]` + "\n"
	if got.Stdout != want {
		t.Errorf("stdout = %q, want %q", got.Stdout, want)
	}

	for _, name := range []string{
		"sbom-cargo-edtf-crate-0.4.2.spdx.json", "sbom-pgrx-pg_edtf-pg16-0.4.2.spdx.json",
		"sbom-pgrx-pg_edtf-pg17-0.4.2.spdx.json", "edtf-0.4.2.spdx.json",
	} {
		body, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatalf("%s was not written: %v", name, err)
		}

		if !bytes.Contains(body, []byte(`"pkg:cargo/chrono@0.4.38"`)) {
			t.Errorf("%s lacks the resolved dependency:\n%s", name, body)
		}
	}

	// stele#126: the document calls the artifact by its name, and the
	// PURL keeps the package's real identity — advisory matching runs
	// on what the artifact IS.
	pg16, err := os.ReadFile(filepath.Join(out, "sbom-pgrx-pg_edtf-pg16-0.4.2.spdx.json"))
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(pg16, []byte(`"name":"pg_edtf-pg16"`)) ||
		!bytes.Contains(pg16, []byte(`"referenceLocator":"pkg:cargo/pg_edtf@0.4.2"`)) {
		t.Errorf("the pg16 document does not name its artifact over the package's real PURL:\n%s", pg16)
	}

	view, err := os.ReadFile(filepath.Join(out, "edtf-0.4.2.spdx.json"))
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(view, []byte(`"name":"edtf@v0.4.2"`)) {
		t.Errorf("the view is not named for the release:\n%s", view)
	}

	if !strings.Contains(got.Stderr, "decision population:") {
		t.Errorf("stderr = %q, want the decision population named", got.Stderr)
	}
}

// TestDeriveInventoriesFromBinaries: shipped binaries speak for the
// release, one document, and the release decides as one.
func TestDeriveInventoriesFromBinaries(t *testing.T) {
	e := inventoriesWorld(t, nil, stubGraph{})

	bins := t.TempDir()
	if err := os.WriteFile(filepath.Join(bins, "stele"), nil, command.OwnerRW); err != nil {
		t.Fatal(err)
	}

	info := releaseInfo("linux", "amd64")
	withBinaries(e, map[string]*debug.BuildInfo{filepath.Join(bins, "stele"): info}, nil)

	out := t.TempDir()

	args := inventoriesArgsFor(t, "go-binary,oci-image", out,
		"--binaries-dir", bins, "--expect-revision", "aaaabbbbccccddddeeeeffff0000111122223333")
	args[slices.Index(args, "--version")+1] = "0.3.0"

	got := e.ran(t, args)
	if got.Code != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got.Code, got.Stderr)
	}

	if got.Stdout != `[""]`+"\n" {
		t.Errorf("stdout = %q, want the one-release population", got.Stdout)
	}

	if _, err := os.Stat(filepath.Join(out, "edtf-0.3.0.spdx.json")); err != nil {
		t.Errorf("the binaries' inventory was not written: %v", err)
	}
}

// TestDeriveInventoriesFromTheDependencyGraph: a tree tracking no
// manifest, no plan and no binaries exports the forge's dependency
// graph — the recorded export, admitted and written as the view.
func TestDeriveInventoriesFromTheDependencyGraph(t *testing.T) {
	recorded, err := os.ReadFile("../../gh/testdata/dependency-graph-sbom.golden")
	if err != nil {
		t.Fatal(err)
	}

	envelope, err := jsonx.DecodeForeign[struct {
		SBOM jsonx.Raw `json:"sbom"`
	}](recorded)
	if err != nil {
		t.Fatal(err)
	}

	e := inventoriesWorld(t, nil, stubGraph{body: envelope.SBOM})

	out := t.TempDir()

	got := e.ran(t, inventoriesArgsFor(t, "source-archive", out, "--name", ".github"))
	if got.Code != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got.Code, got.Stderr)
	}

	if got.Stdout != `[""]`+"\n" {
		t.Errorf("stdout = %q, want the one-release population", got.Stdout)
	}

	// The leading dot goes: a dotfile is skipped by every release-asset
	// glob (measured in the canon: releases shipped without their SBOM).
	written, err := os.ReadFile(filepath.Join(out, "github-0.4.2.spdx.json"))
	if err != nil {
		t.Fatalf("the dependency graph was not written: %v", err)
	}

	if !bytes.Contains(written, []byte("com.github.monumental-archive/.github")) {
		t.Errorf("the written view is not the recorded export:\n%.200s", written)
	}
}

// TestDeriveInventoriesRefusals: every refusal the sequence makes,
// asserted by message.
func TestDeriveInventoriesRefusals(t *testing.T) {
	emptyBins := t.TempDir()

	versionless := []byte(`{"spdxVersion": "SPDX-2.3", "name": "acme/edtf", "packages": [{"name": "x",` +
		` "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:githubactions/actions/checkout"}]}]}`)

	tests := []struct {
		name    string
		tracked []string
		graph   stubGraph
		args    func(t *testing.T, out string) []string
		want    string
	}{
		{
			// shell: "go-binary cannot yet ship beside rust-crate: the
			// inventory would omit the Go binaries' packages (.github#784)"
			name: "a binaries-carry class beside a planning class",
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "go-binary,rust-crate", out)
			},
			want: "derive inventories: go-binary cannot yet ship beside rust-crate: the inventory would omit the" +
				" binaries' packages (.github#784)",
		},
		{
			// shell: "... declare the classes that own the plan, or
			// drop binary-crate from the image" — the image input is the
			// workflow's; the refusal names the planning leg instead.
			name: "a plan while the binaries speak for the release",
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "go-binary,oci-image", out, append([]string{"--binaries-dir", emptyBins},
					withPlans("go-binary", planFiles(t, cratePlan))...)...)
			},
			want: "derive inventories: a build leg emitted an inventory plan while the shipped binaries would speak" +
				" for the whole release — the two describe different artifact sets",
		},
		{
			// shell: "BINARIES_DIR holds no binaries — an inventory of
			// nothing asserts nothing"
			name: "an empty binaries directory",
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "go-binary", out, "--binaries-dir", emptyBins)
			},
			want: "derive inventories: the binaries directory holds no binaries — an inventory of nothing asserts" +
				" nothing",
		},
		{
			name: "a binaries directory that is not there",
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "go-binary", out, "--binaries-dir", filepath.Join(emptyBins, "absent"))
			},
			want: "derive inventories: listing the binaries: lstat ",
		},
		{
			// shell: "pg-majors names 17 but no pgrx inventory covers it"
			name: "a requested variant no plan covers",
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "pgrx-extension", out, append([]string{"--variants", "16,17"},
					withPlans("pgrx-extension", planFiles(t, extPlan16))...)...)
			},
			want: "derive inventories: --variants names 17 but no pgrx-extension inventory covers it",
		},
		{
			name: "variants requested of a release with no variants class",
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "rust-crate", out, append([]string{"--variants", "16"},
					withPlans("rust-crate", planFiles(t, cratePlan))...)...)
			},
			want: "derive inventories: --variants names 16, but no class the release ran declares the variants kind",
		},
		{
			name: "a class the policy does not declare",
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "zig-lib", out)
			},
			want: `derive inventories: class "zig-lib" is not declared in the policy`,
		},
		{
			name: "a class declaring no inventory",
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "wasm-npm", out)
			},
			want: `derive inventories: class "wasm-npm" declares no inventory (evidence.classes.wasm-npm.inventory)` +
				" — the release cannot say what it owes",
		},
		{
			name: "plans that do not pass judgment",
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "rust-crate", out,
					withPlans("rust-crate,pgrx-extension", planFiles(t, cratePlan))...)
			},
			want: "derive inventories: the plans did not pass judgment (FAIL): pgrx-extension: planned-obligation:",
		},
		{
			name: "a plan file that will not read",
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "rust-crate", out,
					withPlans("rust-crate", []string{filepath.Join(out, "absent.json")})...)
			},
			want: "derive inventories: reading a build leg's plan: open ",
		},
		{
			name: "a planned entry naming no closure",
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "rust-crate", out, withPlans("rust-crate", planFiles(t,
					`[{"class": "rust-crate", "doc": "sbom-cargo-edtf-crate"}]`))...)
			},
			want: "derive inventories: sbom-cargo-edtf-crate: the plan names no closure (params are absent)",
		},
		{
			name: "a planned entry naming no package",
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "rust-crate", out, withPlans("rust-crate", planFiles(t,
					`[{"class": "rust-crate", "doc": "sbom-cargo-edtf-crate", "params": {"features": ["x"]}}]`))...)
			},
			want: "derive inventories: sbom-cargo-edtf-crate: params.cargoPackage is absent — the closure has no root",
		},
		{
			name: "planned params of another shape",
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "rust-crate", out, withPlans("rust-crate", planFiles(t,
					`[{"class": "rust-crate", "doc": "sbom-cargo-edtf-crate", "params": {"npmDir": "x"}}]`))...)
			},
			want: "derive inventories: sbom-cargo-edtf-crate: params:",
		},
		{
			name: "a planned package the workspace does not hold",
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "rust-crate", out, withPlans("rust-crate", planFiles(t,
					`[{"class": "rust-crate", "doc": "sbom-cargo-ghost-crate", "params": {"cargoPackage": "ghost"}}]`))...)
			},
			want: `derive inventories: sbom-cargo-ghost-crate: cargo: "ghost" is not a package in this workspace`,
		},
		{
			// shell: "this release tracks a manifest but no build leg
			// emitted an inventory plan — ..." — the tracked paths named.
			name:    "a manifest with no plan",
			tracked: []string{"Cargo.lock"},
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "rust-crate", out)
			},
			want: "derive inventories: this release tracks a manifest (Cargo.lock) but no build leg emitted an" +
				" inventory plan — the per-release inventory is aggregated from per-artifact documents (#492)",
		},
		{
			// shell: reported "N of M PURLs versionless" and published.
			name:  "a dependency graph carrying a versionless PURL",
			graph: stubGraph{body: versionless},
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "source-archive", out)
			},
			want: "derive inventories: the dependency graph: sbom: acme/edtf has 1 PURLs, 1 versionless" +
				" (pkg:githubactions/actions/checkout)",
		},
		{
			name:  "a dependency graph that will not read",
			graph: stubGraph{err: errors.New("gh: acme/edtf has no dependency graph to export")},
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "source-archive", out)
			},
			want: "derive inventories: gh: acme/edtf has no dependency graph to export",
		},
		{
			name: "an output directory that is not there",
			args: func(t *testing.T, out string) []string {
				t.Helper()

				return inventoriesArgsFor(t, "rust-crate", filepath.Join(out, "absent"),
					withPlans("rust-crate", planFiles(t, cratePlan))...)
			},
			want: "derive inventories: --out-dir: open ",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := inventoriesWorld(t, tt.tracked, tt.graph)

			got := e.ran(t, tt.args(t, t.TempDir()))
			if got.Code != command.ExitRefused {
				t.Fatalf("derive = %d, want %d (stderr: %s)", got.Code, command.ExitRefused, got.Stderr)
			}

			if !strings.Contains(got.Stderr, tt.want) {
				t.Errorf("stderr = %q\nwant it to carry %q", got.Stderr, tt.want)
			}
		})
	}
}

// TestDeriveInventoriesTrackedReadFailure: git refusing to say what
// the tree tracks is a refusal, never "tracks nothing".
func TestDeriveInventoriesTrackedReadFailure(t *testing.T) {
	e := inventoriesWorld(t, nil, stubGraph{})

	e.trackedManifests = func(context.Context, string) ([]string, error) {
		return nil, errors.New("gitrepo: /w is not a git repository")
	}

	got := e.ran(t, inventoriesArgsFor(t, "rust-crate", t.TempDir()))
	if got.Code != command.ExitRefused ||
		!strings.Contains(got.Stderr, "derive inventories: gitrepo: /w is not a git repository") {
		t.Fatalf("derive = %d, stderr %q; want the read refusal", got.Code, got.Stderr)
	}
}

// TestDeriveInventoriesUsage: every usage refusal, by message.
func TestDeriveInventoriesUsage(t *testing.T) {
	policy := writeInventoryPlanPolicy(t, inventoriesPolicy)
	notAPolicy := writeInventoryPlanPolicy(t, `{}`)

	base := func(drop string, extra ...string) []string {
		args := []string{"derive", "inventories"}

		for _, kv := range [][2]string{
			{"--policy", policy},
			{"--classes", "rust-crate"},
			{"--repo", "acme/edtf"},
			{"--version", "0.4.2"},
			{"--created", "2026-11-17T12:00:00Z"},
			{"--out-dir", t.TempDir()},
		} {
			if kv[0] != drop {
				args = append(args, kv[0], kv[1])
			}
		}

		return append(args, extra...)
	}

	tests := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"no policy", base("--policy"), command.ExitUsage, "stele derive inventories: --policy is required"},
		{"no classes", base("--classes"), command.ExitUsage, "--classes is required — a release that ran no build leg"},
		{"no repo", base("--repo"), command.ExitUsage, "--repo is required as owner/repo"},
		{"no version", base("--version"), command.ExitUsage, "--version is required, with no v prefix"},
		{"a v-prefixed version", base(
			"", "--version", "v0.4.2",
		), command.ExitUsage, "--version is required, with no v prefix"},
		{"no created", base("--created"), command.ExitUsage, "--created is required"},
		{"no out-dir", base("--out-dir"), command.ExitUsage, "--out-dir is required"},
		{
			"plans without their judgment's inputs",
			base("", "plan.json"),
			command.ExitUsage,
			"--evidence-classes is required to judge the plans",
		},
		{"an unknown flag", base("", "--nope"), command.ExitUsage, "flag provided but not defined: -nope"},
		{
			"the machinery version selects nothing, so it is no flag",
			base("", "--machinery-version", "v1.0.0"),
			command.ExitUsage,
			"flag provided but not defined: -machinery-version",
		},
		{
			// The judgment's classes alone are no usage error: the run
			// goes on to read its policy.
			"evidence classes with no plan to judge",
			append(base("--policy", "--evidence-classes", "rust-crate"), "--policy", notAPolicy),
			command.ExitRefused,
			"derive inventories: " + notAPolicy + ":",
		},
		{
			"a policy that does not load",
			append(base("--policy"), "--policy", notAPolicy),
			command.ExitRefused,
			"derive inventories: " + notAPolicy + ":",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := newDeriveTestEnv(t).ran(t, tt.args)
			if got.Code != tt.code {
				t.Fatalf("derive = %d, want %d (stderr: %s)", got.Code, tt.code, got.Stderr)
			}

			if !strings.Contains(got.Stderr, tt.want) {
				t.Errorf("stderr = %q\nwant it to carry %q", got.Stderr, tt.want)
			}
		})
	}

	t.Run("a failing stdout", func(t *testing.T) {
		e := inventoriesWorld(t, nil, stubGraph{})

		var stderr bytes.Buffer

		args := inventoriesArgsFor(t, "rust-crate", t.TempDir(), withPlans("rust-crate", planFiles(t, cratePlan))...)
		if code := e.run(t.Context(), args, clitest.FailWriter{}, &stderr); code != command.ExitIO {
			t.Fatalf("derive = %d, want %d", code, command.ExitIO)
		}
	})
}

// TestDeriveInventoriesForAStranger: classes this org does not have,
// naming their artifacts their own way — a variants class covering
// its variants by its own template, and a binaries class beside it
// refused by the same rule as the canon's — with no code change.
func TestDeriveInventoriesForAStranger(t *testing.T) {
	e := inventoriesWorld(t, nil, stubGraph{})

	luaPlan := func(v string) string {
		return `[{"class": "lua-module", "doc": "inv-lua-pg_edtf_lua` + v + `", "artifact": "pg_edtf_lua` + v + `",` +
			` "params": {"cargoPackage": "pg_edtf", "features": ["lua` + v + `"]}}]`
	}

	out := t.TempDir()
	args := inventoriesArgsFor(t, "lua-module", out, append([]string{"--variants", "53,54"},
		withPlans("lua-module", planFiles(t, luaPlan("53"), luaPlan("54")))...)...)

	got := e.ran(t, args)
	if got.Code != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got.Code, got.Stderr)
	}

	want := `["inv-lua-pg_edtf_lua53-0.4.2.spdx.json","inv-lua-pg_edtf_lua54-0.4.2.spdx.json"]` + "\n"
	if got.Stdout != want {
		t.Errorf("stdout = %q, want %q", got.Stdout, want)
	}

	got = e.ran(t, inventoriesArgsFor(t, "firmware,lua-module", t.TempDir()))
	if got.Code != command.ExitRefused || !strings.Contains(got.Stderr, "firmware cannot yet ship beside lua-module") {
		t.Fatalf("derive = %d, stderr %q; want the binaries-beside-a-plan refusal", got.Code, got.Stderr)
	}
}

// TestTrackedManifestsReadsARealIndex: the manifests git tracks at any
// depth, and a directory git does not recognise is a failed read, never
// "tracks nothing".
func TestTrackedManifestsReadsARealIndex(t *testing.T) {
	t.Parallel()

	r := gittest.New(t)
	r.File("go.mod", "module m\n", "feat: a module")
	r.File("crates/a/Cargo.lock", "version = 4\n", "feat: a crate")
	r.File("README.md", "# m\n", "docs: say so")

	e := newDeriveTestEnv(t)

	got, err := e.trackedManifests(t.Context(), r.Dir)
	if want := []string{"crates/a/Cargo.lock", "go.mod"}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("trackedManifests = %v, %v, want %v", got, err, want)
	}

	if got, err := e.trackedManifests(t.Context(), t.TempDir()); err == nil {
		t.Fatalf("trackedManifests = %v over a directory that is no repository", got)
	}
}

// TestDeriveInventoriesJudgesItsInputs: the refusals a second class, a
// second plan or a document already there brings, held whole.
func TestDeriveInventoriesJudgesItsInputs(t *testing.T) {
	t.Parallel()

	const (
		extPlan   = `{"class": "pgrx-extension", "doc": "sbom-pgrx-%s", %s "params": {"cargoPackage": "pg_edtf"}}`
		uncovered = "derive inventories: --variants names %s but no pgrx-extension inventory covers it"
		versioned = `{"packages": [
  {"id": "edtf 0.4.2 (path+file:///w/edtf)", "name": "edtf", "version": "0.4.2", "source": ""},
  {"id": "ghost (registry+x)", "name": "ghost", "version": "", "source": "registry+x"}],
 "resolve": {"nodes": [
  {"id": "edtf 0.4.2 (path+file:///w/edtf)", "deps": [{"pkg": "ghost (registry+x)", "dep_kinds": [{"kind": ""}]}]},
  {"id": "ghost (registry+x)", "deps": []}]}}`
	)

	bins := t.TempDir()
	write(t, filepath.Join(bins, "stele"), "")

	named := func(doc, artifact string) string {
		return fmt.Sprintf(extPlan, doc, `"artifact": "`+artifact+`",`)
	}
	planned := func(classes string, plans ...string) []string {
		return append([]string{classes}, withPlans(classes, planFiles(t, plans...))...)
	}
	taken := func(name string) func(*deriveEnv, string) {
		return func(_ *deriveEnv, out string) { write(t, filepath.Join(out, name, "taken"), "") }
	}

	for _, tt := range []struct {
		name string
		// args is the classes, then what follows the release's own flags.
		args []string
		arm  func(e *deriveEnv, out string)
		want string
	}{
		{
			name: "two carrying classes beside two planning ones",
			args: []string{"go-binary,firmware,rust-crate,pgrx-extension"},
			want: "derive inventories: go-binary,firmware cannot yet ship beside rust-crate,pgrx-extension: the" +
				" inventory would omit the binaries' packages (.github#784)",
		},
		{
			name: "a plan beside the binaries",
			args: append([]string{"go-binary", "--binaries-dir", bins}, withPlans("go-binary", planFiles(t, cratePlan))...),
			want: "derive inventories: a build leg emitted an inventory plan while the shipped binaries would speak for" +
				" the whole release — the two describe different artifact sets; declare the classes that own the plan, or" +
				" drop the planning leg",
		},
		{
			name: "a binary that will not read",
			args: []string{"go-binary", "--binaries-dir", bins},
			arm:  func(e *deriveEnv, _ string) { withBinaries(e, nil, errors.New("not a go binary")) },
			want: "derive sbom: " + filepath.Join(bins, "stele") + ": not a go binary",
		},
		{
			name: "the binaries' document already there",
			args: []string{"go-binary", "--binaries-dir", bins},
			arm: func(e *deriveEnv, out string) {
				withBinaries(e, map[string]*debug.BuildInfo{
					filepath.Join(bins, "stele"): releaseInfo("linux", "amd64"),
				}, nil)
				taken("edtf-0.3.0.spdx.json")(e, out)
			},
			want: "derive inventories: --out-dir: openat edtf-0.3.0.spdx.json: is a directory",
		},
		{
			name: "a planned document already there", args: planned("rust-crate", cratePlan),
			arm:  taken("sbom-cargo-edtf-crate-0.3.0.spdx.json"),
			want: "derive inventories: --out-dir: openat sbom-cargo-edtf-crate-0.3.0.spdx.json: is a directory",
		},
		{
			name: "the release view already there", args: planned("rust-crate", cratePlan),
			arm:  taken("edtf-0.3.0.spdx.json"),
			want: "derive inventories: --out-dir: openat edtf-0.3.0.spdx.json: is a directory",
		},
		{
			name: "two documents of one artifact",
			args: planned("pgrx-extension", "["+fmt.Sprintf(extPlan, "a", "")+","+fmt.Sprintf(extPlan, "b", "")+"]"),
			want: "sbom: two documents describe pg_edtf — one artifact, one inventory",
		},
		{
			name: "a closure holding a package with no version", args: planned("rust-crate", cratePlan),
			arm: func(e *deriveEnv, _ string) { withResolver(e, &stubResolver{metadata: versioned}) },
			want: "sbom: edtf-crate@0.4.2 has 2 PURLs, 1 versionless (pkg:cargo/ghost@) — a versionless PURL is invisible" +
				" to every scanner, so an inventory carrying one gates on a set it cannot see",
		},
		{
			name: "a package named empty",
			args: planned("rust-crate", `[{"class": "rust-crate", "doc": "sbom-cargo-a", "params": {"cargoPackage": ""}}]`),
			want: "derive inventories: sbom-cargo-a: params.cargoPackage is absent — the closure has no root",
		},
		{
			name: "two plans that do not pass", args: append([]string{"rust-crate"},
				withPlans("lua-module,pgrx-extension", planFiles(t, "[]"))...),
			want: "derive inventories: the plans did not pass judgment (FAIL): lua-module: planned-obligation: no plan of this" +
				` class names a document under "inv-lua-" — the release would publish and then red on the evidence walk;` +
				` pgrx-extension: planned-obligation: no plan of this class names a document under "sbom-pgrx-" — the` +
				" release would publish and then red on the evidence walk",
		},
		{
			name: "variants no class of the release has",
			args: append(planned("rust-crate", cratePlan)[:1], append([]string{"--variants", "16,17"},
				planned("rust-crate", cratePlan)[1:]...)...),
			want: "derive inventories: --variants names 16,17, but no class the release ran declares the variants kind",
		},
		{
			name: "a variant older than the one planned",
			args: append([]string{"pgrx-extension", "--variants", "15"}, planned("pgrx-extension", extPlan16)[1:]...),
			want: fmt.Sprintf(uncovered, "15"),
		},
		{
			name: "a plan that names no artifact",
			args: append([]string{"pgrx-extension", "--variants", "16"},
				planned("pgrx-extension", "["+fmt.Sprintf(extPlan, "a", "")+"]")[1:]...),
			want: fmt.Sprintf(uncovered, "16"),
		},
		{
			name: "a variant only another class's plan names",
			args: append([]string{"rust-crate,pgrx-extension", "--variants", "16"},
				planned("rust-crate,pgrx-extension", extPlan17, `[{"class": "rust-crate", "doc": "sbom-cargo-a",`+
					` "artifact": "pg_edtf-pg16", "params": {"cargoPackage": "pg_edtf"}},`+
					` {"class": "rust-crate", "doc": "sbom-cargo-b", "params": {"cargoPackage": "edtf"}}]`)[1:]...),
			want: fmt.Sprintf(uncovered, "16"),
		},
		{
			name: "a variant only a class sorting before names",
			args: append([]string{"lua-module,pgrx-extension", "--variants", "16"},
				planned("lua-module,pgrx-extension", "["+named("b", "pg_edtf-pg17")+"]", `[{"class": "lua-module",`+
					` "doc": "inv-lua-a", "artifact": "pg_edtf_lua16", "params": {"cargoPackage": "pg_edtf"}},`+
					` {"class": "lua-module", "doc": "inv-lua-b", "artifact": "pg_edtf-pg16",`+
					` "params": {"cargoPackage": "pg_edtf"}}]`)[1:]...),
			want: fmt.Sprintf(uncovered, "16"),
		},
		{
			name: "two manifests and no plan", args: []string{"rust-crate"},
			arm: func(e *deriveEnv, _ string) {
				e.trackedManifests = func(context.Context, string) ([]string, error) {
					return []string{"Cargo.lock", "go.mod"}, nil
				}
			},
			want: "derive inventories: this release tracks a manifest (Cargo.lock, go.mod) but no build leg emitted an" +
				" inventory plan — the per-release inventory is aggregated from per-artifact documents (#492), and the" +
				" artifact-to-package mapping lives in the build leg that holds it (#537); release through a class whose" +
				" build emits plans",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e, out := inventoriesWorld(t, nil, stubGraph{}), t.TempDir()
			if tt.arm != nil {
				tt.arm(e, out)
			}

			args := inventoriesArgsFor(t, tt.args[0], out, tt.args[1:]...)
			args[slices.Index(args, "--version")+1] = "0.3.0"

			// What went well before it is said first.
			got := e.ran(t, args)
			lines := strings.Split(strings.TrimSuffix(got.Stderr, "\n"), "\n")

			if last := lines[len(lines)-1]; got.Code != command.ExitRefused || got.Stdout != "" || last != tt.want {
				t.Errorf("%+v, want exit %d saying last\n%s", got, command.ExitRefused, tt.want)
			}
		})
	}
}

// graphOf records the repository whose dependency graph was asked for.
type graphOf struct {
	stubGraph

	asked *string
}

func (g graphOf) DependencyGraphSBOM(_ context.Context, owner, repo string) ([]byte, error) {
	*g.asked = owner + " " + repo

	return g.body, g.err
}

// TestDeriveInventoriesPicksItsSource: what a release's classes and flags
// make its inventories come from.
func TestDeriveInventoriesPicksItsSource(t *testing.T) {
	t.Parallel()

	t.Run("a class with nothing of its own is the forge's graph", func(t *testing.T) {
		t.Parallel()

		var asked string

		e := inventoriesWorld(t, nil, stubGraph{})
		e.newDependencyGraph = func() dependencyGraph {
			return graphOf{body: []byte(spdx("edtf")), asked: &asked}
		}

		got := e.ran(t, inventoriesArgsFor(t, "oci-image", t.TempDir()))
		if got.Code != command.ExitOK || asked != "acme edtf" {
			t.Errorf("%+v, asked for %q, want the graph of acme's edtf", got, asked)
		}
	})

	t.Run("a planning class's plans come before its binaries", func(t *testing.T) {
		t.Parallel()

		const plan = `[{"class": "rust-crate", "doc": "sbom-cargo-a",` +
			` "params": {"cargoPackage": "edtf", "features": ["b", "a"]}}]`

		e, resolver := inventoriesWorld(t, nil, stubGraph{}), &stubResolver{metadata: edtfMetadata}
		withResolver(e, resolver)

		args := append([]string{"--binaries-dir", t.TempDir()}, withPlans("rust-crate", planFiles(t, plan))...)
		if got := e.ran(t, inventoriesArgsFor(t, "rust-crate", t.TempDir(), args...)); got.Code != command.ExitOK {
			t.Fatalf("%+v, want exit %d", got, command.ExitOK)
		}

		want, err := cargo.Select("", []string{"b", "a"}, false, false)
		if err != nil || !reflect.DeepEqual(resolver.sel, want) {
			t.Errorf("resolved %+v, want %+v, %v", resolver.sel, want, err)
		}
	})
}

// TestListFiles: in name order of the whole path, which is not the order
// a walk meets a directory and a file beside it in.
func TestListFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clitest.WriteTree(t, dir, map[string]string{"a/b": "", "a.x": "", "c": ""})

	want := []string{filepath.Join(dir, "a.x"), filepath.Join(dir, "a", "b"), filepath.Join(dir, "c")}
	if got, err := listFiles(dir); err != nil || !slices.Equal(got, want) {
		t.Errorf("listFiles = %q, %v, want %q", got, err, want)
	}
}
