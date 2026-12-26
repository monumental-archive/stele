// What an assert target says when it is invoked wrong, held whole: the
// exit code, nothing on stdout, and the one line a caller has to act on.

package assertcmd

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/verify"
)

// refusal is one command line a target refuses, and what it says.
type refusal struct {
	name string
	args []string
	want string
}

// holdRefusals runs each row's command line of one target and holds it to
// a usage refusal in the target's own name.
func holdRefusals(t *testing.T, e *assertEnv, target string, rows []refusal) {
	t.Helper()

	for _, tt := range rows {
		t.Run(tt.name, func(t *testing.T) {
			refusedAsUsage(t, e, append([]string{"assert", target}, tt.args...), "stele assert "+target+": "+tt.want+"\n")
		})
	}
}

// TestEachTargetRefusesAWrongFlagOnce: the parse ends the run, before a
// check that would refuse the missing flags too.
func TestEachTargetRefusesAWrongFlagOnce(t *testing.T) {
	t.Parallel()

	for _, target := range Command(clitest.NewEnv(t)).Subs {
		t.Run(target.Name, func(t *testing.T) {
			t.Parallel()

			refusedAsUsage(t, newAssertEnv(clitest.NewEnv(t)), []string{"assert", target.Name, "--conjure"},
				"stele assert "+target.Name+": flag provided but not defined: -conjure\n")
		})
	}
}

// TestAssertNeedsATarget: a run that names no target, or one there is not,
// is told which there are.
func TestAssertNeedsATarget(t *testing.T) {
	t.Parallel()

	e := newAssertEnv(clitest.NewEnv(t))

	refusedAsUsage(t, e, []string{"assert"}, "stele assert: a target is required: image-facts, evidence, blast-radius, "+
		"tags, chains, plans, permissions, advisories, inventory, signer-certificates or published\n")
	refusedAsUsage(t, e, []string{"assert", "conjure"}, `stele assert: unknown target "conjure" (image-facts, evidence, `+
		"blast-radius, tags, chains, plans, permissions, advisories, inventory, signer-certificates, published)\n")
}

// unreadPolicies is a row per way a policy document will not load, each
// over a command line that is right but for it.
func unreadPolicies(t *testing.T, args ...string) []refusal {
	t.Helper()

	gone := filepath.Join(t.TempDir(), "gone.json")
	empty := clitest.WritePolicy(t, `{}`)

	return []refusal{
		{
			"a policy that is not there", append(slices.Clone(args), "--policy", gone),
			"reading the policy (--policy): open " + gone + ": no such file or directory",
		},
		{
			"a policy that is not one", append(slices.Clone(args), "--policy", empty),
			empty + ": policy: issuer must be present and https",
		},
	}
}

// TestTargetsRefuseWhatTheirFlagsSay: a run that does not state its
// inputs, or states two that contradict each other, is told which.
func TestTargetsRefuseWhatTheirFlagsSay(t *testing.T) {
	t.Parallel()

	const (
		noPolicy  = "--policy is required"
		someRepo  = "--org or --repo is required"
		bothRepos = "--org and --repo are exclusive: one population, named once"
		repoName  = "--repo must be owner/name"
		recording = "--snapshot and --capture are exclusive: replay reads, capture writes"
		noClasses = "--classes is required — a judgment over no classes judges nothing"
	)

	// Every walk names one population the same way.
	population := []refusal{
		{"no population", []string{"--policy", "p", "--vex", "v"}, someRepo},
		{"both populations", []string{"--org", "a", "--repo", "a/b", "--policy", "p", "--vex", "v"}, bothRepos},
		{"a repo with no owner", []string{"--repo", "b", "--policy", "p", "--vex", "v"}, repoName},
		{"no policy", []string{"--org", "a", "--vex", "v"}, noPolicy},
	}
	noVEX := make([]refusal, 0, len(population))

	for _, row := range population {
		row.args = slices.DeleteFunc(slices.Clone(row.args), func(arg string) bool { return arg == "--vex" || arg == "v" })
		noVEX = append(noVEX, row)
	}

	walk := []string{"--org", "a", "--policy", "p"}
	plans := writePlansFixtures(t, `[]`)

	for target, rows := range map[string][]refusal{
		targetEvidence: slices.Concat(noVEX, unreadPolicies(t, "--org", "a"), []refusal{
			{"replay and capture", append(slices.Clone(walk), "--snapshot", "s", "--capture", "c"), recording},
			{
				"an unknown depth", append(slices.Clone(walk), "--depth", "deepish"),
				`--depth "deepish" is not a depth (presence, full)`,
			},
			{
				// A replay of a run whose pins are git objects would fetch
				// them live (stele#384): refused by name, with what to run.
				"full depth from a snapshot", append(slices.Clone(walk), "--depth", "full", "--snapshot", "s"),
				"--snapshot cannot replay --depth full: the release pins are read through git, and a snapshot holds" +
					" no git objects — run --depth full against the live forge, or replay at presence depth",
			},
			{
				"full depth into a capture", append(slices.Clone(walk), "--depth", "full", "--capture", "c"),
				"--capture cannot record --depth full: the release pins are read through git, and a capture records" +
					" no git objects — capture at presence depth, or run --depth full without --capture",
			},
			{
				"a base pin of no scope", append(slices.Clone(walk), "--base-pins", "pins.toml"),
				`invalid value "pins.toml" for flag -base-pins: --base-pins "pins.toml" is not <scope>=<path>`,
			},
		}),
		targetBlastRadius: slices.Concat(population, unreadPolicies(t, "--org", "a", "--vex", "v"), []refusal{
			{"no vex", walk, "--vex is required"},
			{"replay and capture", append(slices.Clone(walk), "--vex", "v", "--snapshot", "s", "--capture", "c"), recording},
		}),
		targetTags:   slices.Concat(noVEX, unreadPolicies(t, "--org", "a")),
		targetChains: slices.Concat(noVEX, unreadPolicies(t, "--org", "a")),
		targetPlans: slices.Concat(unreadPolicies(t, "--classes", "a"), []refusal{
			{"no policy", []string{"--classes", "a"}, noPolicy},
			{"no classes", []string{"--policy", "p"}, noClasses},
			{"a comma is not a class list", []string{"--policy", "p", "--classes", ","}, noClasses},
			{
				"the machinery version selects nothing, so it is no flag",
				[]string{"--policy", "p", "--classes", "a", "--machinery-version", "v1.0.0"},
				"flag provided but not defined: -machinery-version",
			},
			{
				"a plan that will not read is no defective leg",
				[]string{"--policy", plans.policy, "--classes", "a", "/no/such/plan.json"},
				"reading a build leg's plan: open /no/such/plan.json: no such file or directory",
			},
		}),
		targetPermissions: slices.Concat(unreadPolicies(t), []refusal{
			{"no policy", nil, noPolicy},
			{"both populations", []string{"--policy", "p", "--org", "a", "--repo", "a/b"}, bothRepos},
			{"a repo with no owner", []string{"--policy", "p", "--repo", "b"}, repoName},
			{
				"a checkout and a walk",
				[]string{"--policy", "p", "--callers", ".", "--org", "a"},
				"--callers reads a checkout and --org/--repo walk the forge: name one caller population",
			},
			{"replay and capture", append(slices.Clone(walk), "--snapshot", "s", "--capture", "c"), recording},
			{
				"a replay with no walk",
				[]string{"--policy", "p", "--snapshot", "s"},
				"--snapshot and --capture record a forge walk: name --org or --repo",
			},
			{
				"a capture with no walk",
				[]string{"--policy", "p", "--capture", "c"},
				"--snapshot and --capture record a forge walk: name --org or --repo",
			},
			{
				"named files, which this target does not take",
				[]string{"--policy", "p", "extra.yml"},
				"the callers come from --callers, --org or --repo; extra arguments name nothing",
			},
		}),
		targetAdvisories: {
			{"no scan", []string{"--vex", "v", "--subject", "."}, "--scan is required"},
			{"no vex", []string{"--scan", "s", "--subject", "."}, "--vex is required"},
			{
				"no subject",
				[]string{"--scan", "s", "--vex", "v"},
				"--subject is required: a report names what it judged",
			},
			{
				"an unknown scanner",
				[]string{"--scan", "s", "--vex", "v", "--subject", ".", "--scanner", "osv"},
				`--scanner is govulncheck or cargo-deny, not "osv"`,
			},
			{
				"a scan that is not there",
				[]string{"--scan", "/no/such/scan.json", "--vex", t.TempDir(), "--subject", "."},
				"reading the scan (--scan): open /no/such/scan.json: no such file or directory",
			},
		},
		targetInventory: {{
			"no document", nil,
			"at least one inventory document is required — a judgment over none judges nothing",
		}},
	} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()

			holdRefusals(t, newAssertEnv(clitest.NewEnv(t)), target, rows)
		})
	}
}

// TestImageFactsNamesTheInputItLacks: each of the three variables is
// refused by its name, and the first of several missing is the one named.
func TestImageFactsNamesTheInputItLacks(t *testing.T) {
	t.Parallel()

	e := newAssertEnv(clitest.NewEnv(t))
	e.pulls(cleanOCI())

	for _, unset := range [][]string{{"IMAGE"}, {"DIGEST"}, {"FACTS"}, {"IMAGE", "DIGEST", "FACTS"}, {"DIGEST", "FACTS"}} {
		e.handsFacts(`{"rev": "abc"}`, unset...)
		refusedAsUsage(t, e, []string{"assert", "image-facts"}, "stele assert image-facts: "+unset[0]+" must be set\n")
	}
}

// TestTheTrustedRootIsRefusedBeforeTheWalk: a trusted root that is not
// there, or is not one, refuses the walk it was to judge by.
func TestTheTrustedRootIsRefusedBeforeTheWalk(t *testing.T) {
	t.Parallel()

	gone := filepath.Join(t.TempDir(), "gone.json")
	broken := filepath.Join(t.TempDir(), "root.json")

	const noRoot = "not a trusted root"

	if err := os.WriteFile(broken, []byte(noRoot), command.OwnerRW); err != nil {
		t.Fatal(err)
	}

	// What the parser says of the bytes is the parser's to word.
	_, unparsed := verify.LoadTrustAdapter([]byte(noRoot))

	chains := chainsWorld(t, newAssertEnv(clitest.NewEnv(t)))
	deep := clitest.DeepSnapshot(t, nil)

	for target, args := range map[string][]string{
		targetEvidence: {"--org", "acme", "--policy", deep.Policy, "--depth", "full"},
		targetTags:     {"--repo", "acme/widget", "--policy", tagsPolicy(t)},
		targetChains:   {"--org", "acme", "--policy", chains.policy},
	} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()

			holdRefusals(t, newAssertEnv(clitest.NewEnv(t)), target, []refusal{
				{
					"a root that is not there", append(slices.Clone(args), "--trusted-root", gone),
					"trust: read trusted root: open " + gone + ": no such file or directory",
				},
				{
					"no root named, so one is owed through TUF", args,
					clitest.ErrNoNetwork.Error() +
						": plan tuf https://tuf-repo-cdn.sigstore.dev (anchor pinned in this binary)",
				},
				{"a root that is not one", append(slices.Clone(args), "--trusted-root", broken), unparsed.Error()},
			})
		})
	}
}
