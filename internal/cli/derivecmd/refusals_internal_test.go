// What a derive mode says when it refuses, held whole: the exit code,
// nothing on stdout, and the one line a caller has to act on.

package derivecmd

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// TestEachModeRefusesAWrongFlagOnce: the parse ends the run, before a
// check that would refuse the missing flags too.
func TestEachModeRefusesAWrongFlagOnce(t *testing.T) {
	t.Parallel()

	for _, mode := range Command(clitest.NewEnv(t)).Subs {
		t.Run(mode.Name, func(t *testing.T) {
			t.Parallel()

			want := clitest.Ran{
				Code:   command.ExitUsage,
				Stderr: "stele derive " + mode.Name + ": flag provided but not defined: -conjure\n",
			}
			if got := newDeriveTestEnv(t).ran(t, []string{"derive", mode.Name, "--conjure"}); got != want {
				t.Errorf("%+v, want %+v", got, want)
			}
		})
	}
}

// TestModesRefuseWhatTheirFlagsSay: a run that does not state its inputs,
// or states two that contradict each other, is told which.
func TestModesRefuseWhatTheirFlagsSay(t *testing.T) {
	t.Parallel()

	const (
		someRepo    = "--org or --repo is required"
		bothRepos   = "--org and --repo are exclusive: one population, named once"
		repoName    = "--repo must be owner/name"
		archetypes  = "--archetype must be versioned or continuous"
		underivedID = "--id is required unless --repo with --version or --run derives it from the policy's" +
			" blastRadius.vexId"
		viewCoords = "--release-view needs --repo and --version: the view's product is the release's resource"
		judges     = "--expect and --manifest-dir judge, so they need --check; a rewrite takes its version from history"
		classFiles = "--subjects-out and --leg-subjects-out: pgrx-extension-image publishes to a registry; its lines are" +
			" --registry-subjects-out"
	)

	claims := []string{"claims", "--policy", "p", "--repo", "a/b", "--branch", "main"}
	facts := []string{"facts", "--archetype", "continuous", "--repo", "a/b", "--git-dir", ".", "--server-url", forge}
	vexes := []string{"vex", "--policy", "p", "--subjects", "p=i", "--vex", "d", "--released", "r"}
	named := append(slices.Clone(vexes), "--id", "i")
	planned := []string{"vex-subjects", "--policy", "p", "--decision", "d"}
	registry := []string{
		"subjects", "--policy", subjectsPolicy, "--class", "pgrx-extension-image", "--expected", "e", "--dir", "d",
	}

	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{
			"both judging flags, not judging",
			[]string{"bump", "--git-dir", ".", "--expect", "1.0.0", "--manifest-dir", "d"},
			judges,
		},
		{"no repository is owner/name", []string{"version", "--git-dir", ".", "--repo", "widget"}, repoName},

		{"no policy", claims[:1], "--policy is required"},
		{"no repo", claims[:3], "--repo is required"},
		{"a repo with no owner", append(slices.Clone(claims[:3]), "--repo", "widget"), repoName},
		{"no branch", claims[:5], "--branch is required"},
		{
			"replay and capture at once", append(slices.Clone(claims), "--snapshot", "s", "--capture", "c"),
			"--snapshot and --capture are exclusive: replay reads, capture writes",
		},

		{"no archetype", facts[:1], archetypes},
		{"an archetype sorting last", []string{"facts", "--archetype", "weekly"}, archetypes},
		{
			"versioned with no version",
			[]string{"facts", "--archetype", "versioned"},
			"--version is required for a versioned release",
		},
		{
			"continuous with a version",
			[]string{"facts", "--archetype", "continuous", "--version", "1.0.0"},
			"a continuous release has no version surface; --version must not be given",
		},
		{"facts of no repo", facts[:3], "--repo is required"},
		{"facts of a repo with no owner", append(slices.Clone(facts[:3]), "--repo", "widget"), repoName},
		{"no checkout", facts[:5], "--git-dir is required — the released commit dates the release"},
		{"no forge", facts[:7], "--server-url is required — the forge is named, never assumed"},
		{
			"a description and none", append(slices.Clone(facts), "--description", "d", "--no-description"),
			"--no-description and --description contradict each other",
		},

		{
			"classes that are commas",
			[]string{"inventories", "--policy", "p", "--classes", ","},
			"--classes is required — a release that ran no build leg ships nothing to describe",
		},

		{"a population of nobody", []string{"population", "--policy", "p"}, someRepo},
		{"a population named twice", []string{"population", "--policy", "p", "--org", "a", "--repo", "a/b"}, bothRepos},
		{"a population of no owner", []string{"population", "--policy", "p", "--repo", "b"}, repoName},

		{"no tree", []string{"signer-digest", "--policy", "p"}, "one of --workflows or --workflow is required"},

		{"subject lines of a registry class", append(slices.Clone(registry), "--subjects-out", "o"), classFiles},
		{"leg lines of a registry class", append(slices.Clone(registry), "--leg-subjects-out", "o"), classFiles},
		{
			"both lines of a registry class",
			append(slices.Clone(registry), "--subjects-out", "o", "--leg-subjects-out", "o"), classFiles,
		},

		{"no policy", vexes[:1], "--policy is required"},
		{"no subjects", vexes[:3], "--subjects or --inventories is required"},
		{
			"two subject lists", append(slices.Clone(vexes), "--inventories", "d"),
			"--subjects and --inventories are exclusive: one subject list, named once",
		},
		{"no decisions", vexes[:5], "--vex is required"},
		{"no instant", vexes[:7], "--released is required"},
		{"no id", vexes, underivedID},
		{"no id, and a repo", append(slices.Clone(vexes), "--repo", "a/b"), underivedID},
		{
			"a release and a stream", append(slices.Clone(named), "--version", "1", "--run", "2"),
			"--version and --run are exclusive: a document describes a release or a stream publish, not both",
		},
		{"a document of no owner", append(slices.Clone(named), "--repo", "b"), repoName},
		{"a view of nothing", append(slices.Clone(named), "--release-view", "v"), viewCoords},
		{"a view of no repo", append(slices.Clone(named), "--release-view", "v", "--version", "1"), viewCoords},
		{"a view of no version", append(slices.Clone(named), "--release-view", "v", "--repo", "a/b"), viewCoords},

		{"no policy", planned[:1], "--policy is required"},
		{"no decision", planned[:3], "--decision is required"},
		{"a plan over nobody", planned, someRepo},
		{"a plan over two populations", append(slices.Clone(planned), "--org", "a", "--repo", "a/b"), bothRepos},
		{"a plan over no owner", append(slices.Clone(planned), "--repo", "b"), repoName},
		{
			"a store nobody asks", append(slices.Clone(planned), "--org", "a", "--store", "a/b"),
			"--store is read only with --unsigned-only",
		},
		{
			"a store with no name", append(slices.Clone(planned), "--org", "a", "--unsigned-only", "--store", "a"),
			"--unsigned-only needs --store owner/name: the store it asks is named, never assumed",
		},
	} {
		t.Run(tt.args[0]+"/"+tt.name, func(t *testing.T) {
			t.Parallel()

			want := clitest.Ran{Code: command.ExitUsage, Stderr: "stele derive " + tt.args[0] + ": " + tt.want + "\n"}
			if got := newDeriveTestEnv(t).ran(t, append([]string{"derive"}, tt.args...)); got != want {
				t.Errorf("%+v, want %+v", got, want)
			}
		})
	}

	// The two flags whose value refuses itself.
	for _, given := range []string{"", "=x"} {
		t.Run("classes/--given "+given, func(t *testing.T) {
			t.Parallel()

			got := newDeriveTestEnv(t).ran(t, []string{"derive", "classes", "--given", given})
			want := `stele derive classes: invalid value "` + given + `" for flag -given: --given "` + given +
				`" is not name=value` + "\n"

			if got.Code != command.ExitUsage || got.Stderr != want {
				t.Errorf("%+v, want exit %d and %q", got, command.ExitUsage, want)
			}
		})
	}
}

// TestModesSayWhyTheyRefuse: a run whose inputs will not do ends with the
// one line that says so.
func TestModesSayWhyTheyRefuse(t *testing.T) {
	t.Parallel()

	const (
		noPolicy   = "reading the policy (--policy): open gone.json: no such file or directory"
		noEvidence = "the policy declares no evidence section"
		noTable    = "derive claims: the policy declares no source.claims table — the control table is an obligation an" +
			" org declares, and this one has not"
		role = "{owner}/{repo}/.github/workflows/sign.yml"
	)

	claimed, decided := newClaimsFixture(t), vexSubjectsSnapshot(t)
	gone := filepath.Join(t.TempDir(), "gone")
	untabled := clitest.WritePolicy(t, strings.Replace(claimsPolicy, `"claims": {"properties": [
      {"name": "ACME_SOURCE_GATED", "scope": "branchRules",
       "match": {"$contains": [{"type": "required_status_checks"}]}},
      {"name": "ACME_SOURCE_DCO", "scope": "gatedTask", "requiresProperty": "ACME_SOURCE_GATED",
       "file": "mise/config.toml", "tablePath": ["tasks", "lint:dco"]}
    ]},`, "", 1))
	ungated := []string{"claims", "--policy", claimed.policy, "--repo", "acme/widget", "--branch", "main"}
	planned := []string{
		"vex-subjects", "--policy", decided.policy, "--decision", decided.decision, "--org", "acme",
	}
	created := []string{"--created", "2026-08-18T12:00:00Z"}

	outside := clitest.WritePolicy(t, clitest.WithSections(t, clitest.MustRead(t, decided.policy),
		`"population": {"repositories": [{"repo": "widget", "tracks": ["source"], "reason": "no releases"}]}`))

	for name, tt := range map[string]struct {
		args []string
		want string
	}{
		"claims with no policy": {
			[]string{"claims", "--policy", "gone.json", "--repo", "a/b", "--branch", "main"},
			"derive claims: " + noPolicy,
		},
		"a gated table and no tree": {
			ungated, "derive claims: the table declares gatedTask properties, so --canon-root is required — a claim" +
				" carried by the gate rests on the reviewed tree that defines it",
		},
		"a gated table and a tree with no name": {
			append(slices.Clone(ungated), "--canon-root", claimed.canon),
			"derive claims: --canon-digest is required beside --canon-root — a gated claim's evidence names the tree" +
				" it rests on, and an unnamed tree is not evidence",
		},
		"claims replayed from nowhere": {
			append(slices.Clone(ungated), "--canon-root", claimed.canon, "--canon-digest", "ref", "--snapshot", gone),
			"derive claims: --snapshot: gh: snapshot: open " + gone + ": no such file or directory",
		},
		"claims of a policy with no table": {
			[]string{
				"claims", "--policy", decided.policy, "--repo", "a/b", "--branch", "main",
			},
			noTable,
		},
		"claims of a policy whose source has no table": {
			[]string{"claims", "--policy", untabled, "--repo", "a/b", "--branch", "main"}, noTable,
		},
		"classes with no policy": {
			[]string{"classes", "--policy", "gone.json", "--classes", "a"}, "derive classes: " + noPolicy,
		},
		"classes requested as none": {
			[]string{"classes", "--policy", decided.policy},
			"derive classes: assert: no classes requested — a release that builds nothing is not a release",
		},
		"a class nobody declared": {
			[]string{"classes", "--policy", decided.policy, "--classes", "zig"},
			`derive classes: assert: unknown class requested: "zig" is not declared in evidence.classes — an undeclared` +
				" class owes evidence nobody can know",
		},
		"inventories of a policy with no evidence": {
			[]string{
				"inventories", "--policy", claimed.policy, "--classes", "a", "--repo", "a/b", "--version", "1.0.0",
				"--created", "c", "--out-dir", "d",
			},
			"derive inventories: " + noEvidence,
		},
		"an inventory plan of a policy with no evidence": {
			[]string{"inventory-plan", "--policy", claimed.policy, "--class", "a"}, "derive inventory-plan: " + noEvidence,
		},
		"two sources of one inventory": {
			[]string{"sbom", "--cargo-package", "a", "--union", "x"},
			"derive sbom: --cargo-package, --npm-dir and --union are exclusive: one artifact, one source",
		},
		"a cargo inventory dated by nothing": {
			[]string{"sbom", "--cargo-package", "a", "--tree", "/w"},
			"derive sbom: --created is required — an artifact's inventory is dated by the artifact, never by the run" +
				" that described it",
		},
		"an npm inventory dated by nothing": {
			[]string{"sbom", "--npm-dir", "/w"},
			"derive sbom: --created is required — an artifact's inventory is dated by the artifact, never by the run" +
				" that described it",
		},
		"a view of a document that is not there": {
			append([]string{"sbom", "--union", gone, "--union-name", "w"}, created...),
			"derive sbom: reading a document of the view (--union): open " + gone + ": no such file or directory",
		},
		"a templated signer and no repository": {
			[]string{"signer-digest", "--policy", signerPolicy(t, t.TempDir(), role), "--workflows", "d"},
			`derive signer-digest: the policy's signer workflow "` + role + `" is a role, so --repo owner/repo must say` +
				" whose",
		},
		"planned legs of a registry that left nothing": {
			[]string{
				"subjects", "--policy", subjectsPolicy, "--class", "pgrx-extension-image", "--expected",
				plannedFile(t, `["17"]`), "--dir", gone,
			},
			"derive subjects: release: reading the asset directory: open " + gone + ": no such file or directory",
		},
		"a plan replayed from nowhere": {
			append(slices.Clone(planned), "--snapshot", gone),
			"derive vex-subjects: --snapshot: gh: snapshot: open " + gone + ": no such file or directory",
		},
		"a plan over a policy with no evidence": {
			[]string{
				"vex-subjects", "--decision", "d", "--org", "acme",
				"--policy", clitest.WithoutSection(t, decided.policy, "evidence"),
			},
			"derive vex-subjects: " + noEvidence,
		},
		"a plan over an organisation that will not list": {
			planned, "derive vex-subjects: population: listing acme: gh: /orgs/acme/repos?per_page=100: Get " +
				`"https://api.github.com/orgs/acme/repos?per_page=100": the gate does not reach the network: ` +
				"https://api.github.com/orgs/acme/repos?per_page=100",
		},
		"a plan over nobody on the track": {
			[]string{
				"vex-subjects", "--decision", decided.decision, "--org", "acme", "--policy", outside,
				"--snapshot", decided.dir,
			},
			"derive vex-subjects: population: the policy declares acme outside the dependency track, and this walk judges" +
				" dependency — what owes nothing there has nothing to judge",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			want := clitest.Ran{Code: command.ExitRefused, Stderr: tt.want + "\n"}
			if got := newDeriveTestEnv(t).ran(t, append([]string{"derive"}, tt.args...)); got != want {
				t.Errorf("%+v, want %+v", got, want)
			}
		})
	}
}
