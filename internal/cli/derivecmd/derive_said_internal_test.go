package derivecmd

import (
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
)

// deriveSays is one derive run and what differs in it from run to run.
type deriveSays struct {
	e     *deriveEnv
	args  []string
	swaps []string
}

// holdDeriveSays runs each row and holds what it says, whole, to the
// golden of its name, and each write of one that went well is held too.
func holdDeriveSays(t *testing.T, rows map[string]deriveSays) {
	t.Helper()

	for name, tt := range rows {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := tt.e.ran(t, append([]string{"derive"}, tt.args...))
			if got.Code == command.ExitOK {
				tt.e.sweep(t, append([]string{"derive"}, tt.args...))
			}

			clitest.Said(t, got, filepath.Join("testdata", "derive-said", name+".golden"),
				append(tt.swaps, command.Version(), "VERSION")...)
		})
	}
}

// TestDeriveClaimsSays: the controls written, a table that rests nothing
// on the reviewed tree and so asks for none, and a payload that could
// not be placed.
func TestDeriveClaimsSays(t *testing.T) {
	t.Parallel()

	f := newClaimsFixture(t)
	out, absent := t.TempDir(), t.TempDir()

	ungated := filepath.Join(t.TempDir(), "policy.json")
	write(t, ungated, strings.Replace(claimsPolicy, `,
      {"name": "ACME_SOURCE_DCO", "scope": "gatedTask", "requiresProperty": "ACME_SOURCE_GATED",
       "file": "mise/config.toml", "tablePath": ["tasks", "lint:dco"]}`, "", 1))

	holdDeriveSays(t, map[string]deriveSays{
		"claims": {e: newDeriveTestEnv(t), args: f.args("--out", filepath.Join(out, "claims.json"))},
		"claims-without-a-tree": {e: newDeriveTestEnv(t), args: []string{
			"claims", "--policy", ungated, "--repo", "acme/widget", "--branch", "main", "--snapshot", f.snapshot,
			"--out", filepath.Join(out, "ungated.json"),
		}},
		"claims-unwritable": {
			e: newDeriveTestEnv(t), args: f.args("--out", filepath.Join(absent, "gone", "claims.json")),
			swaps: []string{absent, "DIR"},
		},
	})
}

// TestDeriveClassesSays: the classes and the outputs they declare, with
// each write of either held.
func TestDeriveClassesSays(t *testing.T) {
	t.Parallel()

	holdDeriveSays(t, map[string]deriveSays{
		"classes": {
			e: newDeriveTestEnv(t), args: []string{"classes", "--policy", classesPolicy(t), "--classes", "firmware"},
		},
	})
}

// TestDeriveFactsSays: which of the three tiers the licence came from.
func TestDeriveFactsSays(t *testing.T) {
	t.Parallel()

	world := func(licence string) *deriveEnv {
		e := newDeriveTestEnv(t)
		withFactsHistory(e, goodFactsStub(), nil)
		withMeta(t, e, licence, "a widget")

		return e
	}
	args := func(tree string) []string {
		return []string{
			"facts", "--archetype", "continuous", "--repo", "acme/widget", "--server-url", forge, "--git-dir", tree,
		}
	}

	holdDeriveSays(t, map[string]deriveSays{
		"facts-manifest": {e: world(""), args: args(cargoTree(t, "[package]\nlicense = \"MIT\"\n"))},
		"facts-reuse":    {e: world(""), args: args(reuseTree(t, "Apache-2.0"))},
		"facts-forge":    {e: world("Apache-2.0"), args: args(t.TempDir())},
	})
}

// TestDeriveInventoriesSays: each source a release's inventories come
// from, how much each document holds, and one that could not be placed.
func TestDeriveInventoriesSays(t *testing.T) {
	t.Parallel()

	bins := t.TempDir()
	write(t, filepath.Join(bins, "stele"), "")

	shipped := inventoriesWorld(t, nil, stubGraph{})
	withBinaries(shipped, map[string]*debug.BuildInfo{filepath.Join(bins, "stele"): releaseInfo("linux", "amd64")}, nil)

	carried := inventoriesArgsFor(t, "go-binary,firmware,oci-image", t.TempDir(),
		"--binaries-dir", bins, "--expect-revision", "aaaabbbbccccddddeeeeffff0000111122223333")
	carried[slices.Index(carried, "--version")+1] = "0.3.0"

	graph := `{"spdxVersion": "SPDX-2.3", "name": "acme/edtf", "packages": [{"name": "x", "externalRefs": [` +
		`{"referenceType": "purl", "referenceLocator": "pkg:cargo/x@1.0.0"}]}]}`

	occupied := t.TempDir()
	write(t, filepath.Join(occupied, "edtf-0.4.2.spdx.json", "taken"), "")

	holdDeriveSays(t, map[string]deriveSays{
		"inventories-plans": {
			e: inventoriesWorld(t, nil, stubGraph{}),
			args: inventoriesArgsFor(t, "rust-crate,pgrx-extension", t.TempDir(), append([]string{"--variants", "16"},
				withPlans("rust-crate,pgrx-extension", planFiles(t, cratePlan, extPlan16))...)...)[1:],
		},
		"inventories-binaries": {e: shipped, args: carried[1:]},
		"inventories-graph": {
			e:    inventoriesWorld(t, nil, stubGraph{body: []byte(graph)}),
			args: inventoriesArgsFor(t, "source-archive", t.TempDir())[1:],
		},
		"inventories-occupied": {
			e:    inventoriesWorld(t, nil, stubGraph{body: []byte(graph)}),
			args: inventoriesArgsFor(t, "source-archive", occupied)[1:],
		},
	})
}

// TestDeriveSBOMSays: one document from each source, the creator named
// by the version this binary reports.
func TestDeriveSBOMSays(t *testing.T) {
	t.Parallel()

	crate, module := newDeriveTestEnv(t), newDeriveTestEnv(t)
	withResolver(crate, &stubResolver{metadata: cargoMetadata})
	withNpmResolver(module, &stubNpmResolver{tree: []byte(
		`{"name": "@acme/widget-wasm", "version": "1.2.0", "dependencies": {"zlib-shim": {"version": "3.0.0"}}}`,
	)})

	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.spdx.json"), filepath.Join(dir, "b.spdx.json")
	writeUnionInput(t, a, "widget-cli")
	writeUnionInput(t, b, "widget-npm")

	created := []string{"--created", "2026-08-18T12:00:00Z"}

	holdDeriveSays(t, map[string]deriveSays{
		"sbom-no-source": {e: newDeriveTestEnv(t), args: []string{"sbom"}},
		"sbom-cargo": {
			e: crate, args: append([]string{"sbom", "--cargo-package", "lab-cli", "--tree", "/w"}, created...),
		},
		"sbom-npm": {e: module, args: append([]string{"sbom", "--npm-dir", "/w"}, created...)},
		"sbom-union": {
			e:    newDeriveTestEnv(t),
			args: append([]string{"sbom", "--union", a + "," + b, "--union-name", "widget@1.0.0"}, created...),
		},
	})
}

// TestDerivePopulationSays: each way the question ends without a
// population, in the command's name.
func TestDerivePopulationSays(t *testing.T) {
	t.Parallel()

	policy := popPolicy(t, popRoster)

	holdDeriveSays(t, map[string]deriveSays{
		"population-no-policy": {
			e: popEnv(t, popOrg()), args: []string{"population", "--policy", "gone.json", "--org", "acme"},
		},
		"population-disagrees": {
			e:    popEnv(t, &popForge{repos: []gh.Repo{{Name: "canon"}, {Name: "lab"}}}),
			args: []string{"population", "--policy", policy, "--org", "acme"},
		},
		"population-unlisted": {
			e: popEnv(t, struct{ gh.Forge }{}), args: []string{"population", "--policy", policy, "--org", "acme"},
		},
		"population-other-tracks": {
			e:    popEnv(t, popOrg()),
			args: []string{"population", "--policy", policy, "--repo", "acme/signer", "--tracks", "build"},
		},
	})
}

// TestDeriveVEXSays: a document rendered, one there is nothing to put
// in, and a policy that names no author.
func TestDeriveVEXSays(t *testing.T) {
	t.Parallel()

	c := coveredRelease(t)

	idle := vexFixture(t, "")
	idleEnv := newDeriveTestEnv(t)
	scan := fakeScanner{byInventory: map[string]string{"A": finding("CVE-9", "x", "1", "Debian:12")}}
	clitest.WithScanner(idleEnv.Env, scan)

	args := vexArgsFor(idle, "p="+inventory(t, idle, "a.spdx.json", labelled("A")))

	holdDeriveSays(t, map[string]deriveSays{
		"vex":         {e: c.e, args: vexArgsFor(c.dir, c.subject)},
		"vex-nothing": {e: idleEnv, args: args},
		"vex-no-author": {
			e: newDeriveTestEnv(t), args: withPolicy(args, vexPolicyWith(t, idle, `,
				"blastRadius": {"osEcosystems": ["debian"]}`)),
			swaps: []string{idle, "DIR"},
		},
		"vex-unwritable": {
			e: c.e, args: append(vexArgsFor(c.dir, c.subject), "--out", filepath.Join(c.dir, "gone", "v.json")),
			swaps: []string{c.dir, "DIR"},
		},
	})
}

// TestDeriveVEXSubjectsSays: the plan's count, and what a run that has
// none says.
func TestDeriveVEXSubjectsSays(t *testing.T) {
	t.Parallel()

	snap := vexSubjectsSnapshot(t)
	root := filepath.Dir(snap.dir)
	args := func(policy, out string) []string {
		return []string{
			"vex-subjects", "--org", "acme", "--policy", policy, "--decision", snap.decision, "--snapshot", snap.dir,
			"--out", filepath.Join(root, out),
		}
	}
	scanned := func() *deriveEnv {
		e := newDeriveTestEnv(t)
		clitest.WithScanner(e.Env, clitest.ScriptedScanner{Report: vexSubjectsScan})

		return e
	}
	bare := clitest.WritePolicy(t, "{"+clitest.MinimalMembers+"}")

	holdDeriveSays(t, map[string]deriveSays{
		"vex-subjects":            {e: scanned(), args: args(snap.policy, "plan.json"), swaps: []string{root, "DIR"}},
		"vex-subjects-unwritable": {e: scanned(), args: args(snap.policy, "gone/plan.json"), swaps: []string{root, "DIR"}},
		"vex-subjects-no-policy":  {e: scanned(), args: args("", "plan.json")},
		"vex-subjects-undeclared": {e: scanned(), args: args(bare, "plan.json"), swaps: []string{bare, "POLICY"}},
	})
}
