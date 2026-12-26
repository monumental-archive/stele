// What a run says of what it judged, and of what it could not, held whole
// to a golden: the lines, the report document and the exit code.

package assertcmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh/ghtest"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/workflow"
)

// assertSays is one run of a target and what differs in it from run to
// run.
type assertSays struct {
	e     *assertEnv
	args  []string
	swaps []string
}

// holdAssertSays runs each row and holds what it says to the golden of
// its name.
func holdAssertSays(t *testing.T, rows map[string]assertSays) {
	t.Helper()

	for name, tt := range rows {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			clitest.Said(t, tt.e.ran(t, append([]string{"assert"}, tt.args...)),
				filepath.Join("testdata", "assert-said", name+".golden"), tt.swaps...)
		})
	}
}

// TestEvidenceSays: a walk that lost its forge halfway, and one at full
// depth over a policy that reads the store too, which resolves the one
// trusted root both read by.
func TestEvidenceSays(t *testing.T) {
	t.Parallel()

	torn := evidenceSnapshot(t)
	if err := os.Remove(filepath.Join(torn.Dir, "acme", "widget", "tags.json")); err != nil {
		t.Fatal(err)
	}

	const image = "docker.io/library/debian:trixie@sha256:"

	digest := chain.SHA256Hex([]byte("the base"))
	pins := filepath.Join(t.TempDir(), "pins.toml")
	clitest.WriteTree(t, filepath.Dir(pins), map[string]string{"pins.toml": `images = ["` + image + digest + `"]`})

	deep := stageDeep(t, func(files map[string]string) {
		based := strings.Replace(files["policy.json"], `"classes": {`, `"baseImages": {"scopes": [{"name": "org-pins",
		  "mechanism": "pin-file", "pinFile": "no-such-pins.toml", "attestorRepo": ".github",
		  "attestorIdentity": "https://github.com/acme/.github/.github/workflows/base-attest.yml@refs/heads/main",
		  "predicateType": "https://acme.example/approval/v1"}]}, "classes": {`, 1)
		files["policy.json"] = based
		files["snap/acme/.github/attestations/"+digest+".json"] = `[{"bundle": true}]`
	})
	e := newAssertEnv(clitest.NewEnv(t))
	e.proves(attestorBV{payload: okStatement})
	e.reverifies(passDeep{})
	e.reads(clitest.SnapshotAt(t, deep.snap))

	holdAssertSays(t, map[string]assertSays{
		"evidence-torn": {
			e: newAssertEnv(clitest.NewEnv(t)),
			args: []string{
				"evidence", "--org", "acme", "--policy", torn.Policy, "--snapshot", torn.Dir, "--json",
			},
		},
		"evidence-deep": {
			e: e, args: append(slices.Clone(deep.args[1:]), "--base-pins", "org-pins="+pins, "--json"),
			swaps: []string{filepath.Dir(deep.snap), "WORLD"},
		},
	})
}

// TestThePolicyNamesTheDebtFile: the defects written down in the file
// the policy names are excused, unless the run is pointed at another.
func TestThePolicyNamesTheDebtFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clitest.WriteTree(t, dir, map[string]string{"debt.txt": "widget@v1.0.0(checksums.txt)\n", "none.txt": ""})

	debt := filepath.Join(dir, "debt.txt")
	snap := clitest.EvidenceSnapshot(t, func(files map[string]string) {
		files["policy.json"] = clitest.WithSections(t, files["policy.json"],
			`"debtFile": `+string(clitest.MustMarshal(t, debt)))
		files["snap/acme/widget/releases/v1.0.0/assets.json"] = string(clitest.MustMarshal(t, ghtest.Listing([]string{
			"evidence-manifest.json", "app.spdx.json", "attestations-image.intoto.jsonl",
		}, nil)))
	})
	args := []string{"evidence", "--org", "acme", "--policy", snap.Policy, "--snapshot", snap.Dir}

	holdAssertSays(t, map[string]assertSays{
		"evidence-debt": {e: newAssertEnv(clitest.NewEnv(t)), args: append(slices.Clone(args), "--json"), swaps: []string{
			dir, "DIR",
		}},
		"evidence-other-debt": {
			e: newAssertEnv(clitest.NewEnv(t)), args: append(slices.Clone(args), "--debt", filepath.Join(dir, "none.txt")),
		},
	})
}

// TestImageFactsSay: an image that carries its facts, and a registry that
// would not answer for it.
func TestImageFactsSay(t *testing.T) {
	t.Parallel()

	over := func(registry clitest.ScriptedOCI) *assertEnv {
		e := newAssertEnv(clitest.NewEnv(t))
		e.pulls(registry)
		e.handsFacts(`{"rev": "abc"}`)

		return e
	}

	holdAssertSays(t, map[string]assertSays{
		"image-facts": {e: over(cleanOCI()), args: []string{"image-facts"}},
		"image-facts-unread": {
			e: over(clitest.ScriptedOCI{IndexErr: errors.New("registry torn")}), args: []string{"image-facts", "--json"},
		},
	})
}

// TestAdvisoriesSay: a scan that is not one is named by the scanner that
// was to have written it.
func TestAdvisoriesSay(t *testing.T) {
	t.Parallel()

	f := advisoryFixture(t, "", "")

	holdAssertSays(t, map[string]assertSays{"advisories-unread": {
		e:    newAssertEnv(clitest.NewEnv(t)),
		args: []string{"advisories", "--scan", f.scan, "--vex", f.vex, "--subject", "acme/widget", "--json"},
	}})
}

// TestBlastRadiusSays: a recording that is not there is what the run
// could not read.
func TestBlastRadiusSays(t *testing.T) {
	t.Parallel()

	blast := blastSnapshot(t)

	holdAssertSays(t, map[string]assertSays{"blast-radius-no-recording": {
		e: newAssertEnv(clitest.NewEnv(t)),
		args: []string{
			"blast-radius", "--org", "acme", "--policy", blast.Policy, "--vex", blast.vex, "--snapshot", "/no/such",
		},
	}})
}

// TestChainsSay: a founded chain whose every link verifies is counted by
// its links.
func TestChainsSay(t *testing.T) {
	t.Parallel()

	repo := newLinkedRelease(t)
	remotes := clitest.GitRemotes(t, map[string]*gittest.Repo{"acme/widget": repo.Repo})

	e := newAssertEnv(clitest.NewEnv(t))
	e.proves(repo.BV)
	// How long a fetch took is gitfetch's to say, and no two runs of it
	// agree.
	e.NewGitSession = func(want gitfetch.Want, _ func(string, ...any)) *gitfetch.Session {
		return remotes(want, func(string, ...any) {})
	}

	px := clitest.NewInputs(t)

	holdAssertSays(t, map[string]assertSays{"chains": {
		e: e,
		args: []string{
			"chains", "--repo", "acme/widget", "--trusted-root", px.Root, "--json",
			"--policy", clitest.WritePolicy(t, clitest.WithSections(t, clitest.Policy, `"chains": {"exceptions": []}`)),
		},
		swaps: []string{px.Root, "ROOT", repo.release[:12], "RELEASE", repo.genesis[:12], "GENESIS"},
	}})
}

// unreadForge lists its repositories and answers for none of their
// workflows.
type unreadForge struct{ listedForge }

func (*unreadForge) Workflows(context.Context, string, string) ([]workflow.File, error) {
	return nil, errors.New("HTTP 500")
}

// TestPermissionsSay: what the join read of each caller, wherever the
// callers are, and of each it could not read.
func TestPermissionsSay(t *testing.T) {
	t.Parallel()

	tree := permissionsCheckout(t, permissionsCLIGrantingCaller)

	// The first directory the policy declares is not in this checkout.
	templates := t.TempDir()
	clitest.WriteTree(t, templates, map[string]string{"workflow-templates/gate.yml": permissionsCLIShortCaller})

	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, command.OwnerRW); err != nil {
		t.Fatal(err)
	}

	recorded := func(files map[string]string) string {
		dir := t.TempDir()
		clitest.WriteTree(t, dir, files)

		return dir
	}
	members := recorded(map[string]string{
		"acme/repos.json":                `[{"name": "gadget"}, {"name": "widget"}]`,
		"acme/gadget/workflows/gate.yml": permissionsCLIGrantingCaller,
		"acme/widget/workflows/gate.yml": permissionsCLIShortCaller,
	})
	alone := recorded(map[string]string{"acme/repos.json": `[{"name": "widget"}]`})

	uncovered := clitest.WritePolicy(t, clitest.WithSections(t, permissionsCLIPolicy, `"population": {
	  "coverage": {"visibility": ["public"]},
	  "repositories": [{"repo": "widget"}, {"repo": "vault", "visibility": "private"}]}`))

	over := func(policy string, extra ...string) assertSays {
		return assertSays{
			e: newAssertEnv(clitest.NewEnv(t)), args: append([]string{"permissions", "--policy", policy}, extra...),
			swaps: []string{tree.root, "TREE", templates, "TEMPLATES", file, "FILE"},
		}
	}
	held := func(extra ...string) assertSays { return over(tree.policy, append(extra, "--tree", tree.root)...) }

	unread := held("--org", "acme")
	unread.e.reads(&unreadForge{listedForge{repos: []string{"widget"}}})

	holdAssertSays(t, map[string]assertSays{
		"permissions-json":           held("--callers", tree.root, "--json"),
		"permissions-second-dir":     held("--callers", templates),
		"permissions-no-callers":     held("--callers", "/no/such"),
		"permissions-callers-a-file": held("--callers", file),
		"permissions-tree-a-file":    over(tree.policy, "--tree", file),
		"permissions-no-tree":        over(tree.policy, "--tree", "/no/such"),
		"permissions-empty-tree":     over(tree.policy, "--tree", emptyTreeCheckout(t), "--callers", tree.root, "--json"),
		"permissions-org":            held("--org", "acme", "--snapshot", members),
		"permissions-member-unread":  unread,
		"permissions-uncovered":      over(uncovered, "--tree", tree.root, "--org", "acme", "--snapshot", alone),
	})
}

// TestPublishedSays: the release named in the report, a verdict fed by a
// proof, and a failure that leaves no manifest and names none.
func TestPublishedSays(t *testing.T) {
	t.Parallel()

	f := newPubFixture(t)
	over := func(s *pubStores, extra ...string) assertSays {
		e := newAssertEnv(clitest.NewEnv(t))
		s.serve(e)
		e.pulls(clitest.ScriptedOCI{Resolved: "sha256:" + pubA})

		return assertSays{e: e, args: append([]string{
			"published", "--policy", f.policy, "--repo", "acme/widget", "--subjects", f.subjects,
			"--package", ".tgz=@acme/widget@1.0.0",
		}, extra...)}
	}

	holdAssertSays(t, map[string]assertSays{
		"published-release": over(liveStores(), "--release-tag", "v1.0.0", "--images", f.images, "--json"),
		"published-verdict": over(liveStores(), "--mode", "verdict"),
		"published-unread":  over(&pubStores{}),
	})
}

// TestSignerCertificatesSay: a log whose head cannot be judged against
// what the run was asked is the subject of the report.
func TestSignerCertificatesSay(t *testing.T) {
	t.Parallel()

	l := newSignerLog(t, signerFillers(10))

	holdAssertSays(t, map[string]assertSays{"signer-certificates-beyond": {
		e: signerEnv(t, l, &signerForgeStub{}, nil),
		args: []string{
			"signer-certificates", "--policy", signerPolicyFile(t, l.srv.URL), "--org", "monumental-archive",
			"--checkpoint", filepath.Join(t.TempDir(), "cp.json"), "--trusted-root", l.trustedRoot(t),
			"--start-at", "18446744073709551615", "--json",
		},
		swaps: []string{l.srv.URL, "LOG"},
	}})
}
