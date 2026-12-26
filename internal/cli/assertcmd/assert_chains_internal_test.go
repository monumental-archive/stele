// Wiring tests for `stele assert chains` (stele#94): usage refusals,
// the section and source-authority gates, and the end-to-end paths
// over a real repository the run fetches (stele#384) that never need
// the crypto engine — an unactivated repo is judged before
// verification, which is exactly the case the walk owns.

package assertcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/chain/chaintest"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/verify"
)

// chainsFiles is the world chainsWorld stages: the repository the run
// fetches, and the paths of the policy and the trusted root.
type chainsFiles struct {
	lab          *gittest.Repo
	policy, root string
}

// chainsWorld writes a policy (a chains section with one declared
// exception, and the source section it is audited against), replays the
// org listing — one repository — from a forge snapshot, and builds
// that repository for the run to fetch: one commit on main and no
// ledger, so it is unactivated.
func chainsWorld(t *testing.T, e *assertEnv) chainsFiles {
	t.Helper()

	dir := t.TempDir()

	files := map[string]string{
		// The org listing: the population is still the forge's to list.
		"snap/acme/repos.json": `[{"name": "lab"}]`,
		"policy.json": `{` + clitest.MinimalMembers + `, ` +
			`"evidence": {"sbomSuffix": ".spdx.json", "checksums": "checksums.txt", ` +
			`"umbrellaBundle": "attestations.intoto.jsonl", "manifestAsset": "evidence-manifest.json", ` +
			`"classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}}, ` +
			`"chains": {"exceptions": [{"repo": "lab", "reason": "lab-first activation"}]}, ` +
			`"source": {` +
			`"identity": "https://github.com/{owner}/{repo}/.github/workflows/source-attest.yml@refs/heads/main", ` +
			`"provenancePredicateType": "https://example.com/source-provenance/v1", ` +
			`"propertyPrefix": "ORG_SOURCE_", ` +
			`"resourceUri": "git+https://github.com/{owner}/{repo}", ` +
			`"protectedBranches": [{"name": "main", "notesRef": "refs/notes/commits", ` +
			`"targetLevel": "SLSA_SOURCE_LEVEL_2", ` +
			`"levels": [{"level": "SLSA_SOURCE_LEVEL_2", ` +
			`"requiredProperties": [{"name": "ORG_SOURCE_GATED", "since": "2026-01-01T00:00:00Z"}]}]}], ` +
			`"healedContinuity": false, "underclaimLevel": "SLSA_SOURCE_LEVEL_1"}}`,
		"root.json": `{"seam": "swallows this"}`,
	}

	for path, content := range files {
		full := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	e.reads(clitest.SnapshotAt(t, filepath.Join(dir, "snap")))

	lab := gittest.New(t)
	lab.Commit("feat: the lab")
	e.fetches(t, map[string]*gittest.Repo{"acme/lab": lab})

	return chainsFiles{
		lab: lab, policy: filepath.Join(dir, "policy.json"), root: filepath.Join(dir, "root.json"),
	}
}

// unprovenChains installs a bundle verifier that never verifies — these
// tests exercise routing; the trust boundary is proven in internal/trust
// and internal/verify.
func unprovenChains(e *assertEnv) { e.proves(attestorBV{payload: okStatement}) }

func TestAssertChainsDeclaredExceptionPasses(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	chains := chainsWorld(t, e)
	unprovenChains(e)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "chains", "--org", "acme", "--policy", chains.policy,
		"--trusted-root", chains.root,
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}

	if !strings.Contains(stdout.String(), "PASS") {
		t.Errorf("stdout = %q, want the PASS verdict", stdout.String())
	}
}

func TestAssertChainsUnactivatedWithoutExceptionFails(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	chains := chainsWorld(t, e)
	unprovenChains(e)

	// Rewrite the policy with no exceptions: the same unactivated
	// repository is now a finding.
	bare := filepath.Join(t.TempDir(), "policy.json")

	content, err := os.ReadFile(chains.policy)
	if err != nil {
		t.Fatal(err)
	}

	stripped := strings.Replace(string(content),
		`[{"repo": "lab", "reason": "lab-first activation"}]`, `[]`, 1)
	if err := os.WriteFile(bare, []byte(stripped), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "chains", "--org", "acme", "--policy", bare,
		"--trusted-root", chains.root, "--json",
	}, &stdout, &stderr)
	if code != command.ExitRefused {
		t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s", code, command.ExitRefused, stdout.String(), stderr.String())
	}

	doc := clitest.DecodeReport(t, stdout.String())
	if doc.Verdict == nil || *doc.Verdict != "FAIL" {
		t.Fatalf("verdict = %v, want FAIL", doc.Verdict)
	}
}

// TestAssertChainsWithoutTheProtectedBranchRefuses: the ledger is
// founded and the branch the policy protects is not in the repository,
// so there is no history to walk, and the run says which ref it wanted.
func TestAssertChainsWithoutTheProtectedBranchRefuses(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	chains := chainsWorld(t, e)
	unprovenChains(e)

	chains.lab.Note("refs/notes/commits", chains.lab.Git("rev-parse", "HEAD"), chaintest.Link(chaintest.Founding))
	chains.lab.Git("branch", "-m", "main", "trunk")

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "chains", "--org", "acme", "--policy", chains.policy,
		"--trusted-root", chains.root,
	}, &stdout, &stderr)
	if code != command.ExitRefused {
		t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s", code, command.ExitRefused, stdout.String(), stderr.String())
	}

	if want := "gitrepo: resolve refs/heads/main: "; !strings.Contains(stdout.String(), want) {
		t.Errorf("stdout = %q, want it to say %q", stdout.String(), want)
	}
}

// TestAssertChainsFoundedButRefusedFails drives the real chainWalker
// binding: the repository IS founded (a link-shaped note exists), so
// the walk reaches verify.Chain over the fetched history — and the
// note fails the engine's stricter decode, leaving the tip unlinked.
// The declared opt-out matches the subject and must not excuse the
// defect.
func TestAssertChainsFoundedButRefusedFails(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	chains := chainsWorld(t, e)
	unprovenChains(e)

	chains.lab.Note("refs/notes/commits", chains.lab.Git("rev-parse", "HEAD"), chaintest.Link(chaintest.Founding))

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "chains", "--org", "acme", "--policy", chains.policy,
		"--trusted-root", chains.root, "--json",
	}, &stdout, &stderr)
	if code != command.ExitRefused {
		t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s", code, command.ExitRefused, stdout.String(), stderr.String())
	}

	doc := clitest.DecodeReport(t, stdout.String())
	if doc.Verdict == nil || *doc.Verdict != "FAIL" {
		t.Fatalf("verdict = %v, want FAIL — an opt-out excuses absence, never a founded chain's defect", doc.Verdict)
	}
}

func TestAssertChainsSectionGates(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	chains := chainsWorld(t, e)
	unprovenChains(e)

	for section, want := range map[string]string{
		"chains": "the policy declares no chains section",
		"source": "the policy declares no source section — the chain audit needs one",
	} {
		t.Run("no "+section+" section", func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			code := e.run(t.Context(), []string{
				"assert", "chains", "--org", "acme", "--policy", clitest.WithoutSection(t, chains.policy, section),
				"--trusted-root", chains.root,
			}, &stdout, &stderr)
			if code != command.ExitUsage || !strings.Contains(stderr.String(), want) {
				t.Fatalf("Run = %d, stderr = %q, want %q", code, stderr.String(), want)
			}
		})
	}

	t.Run("a torn listing seals CANNOT_JUDGE", func(t *testing.T) {
		e.reads(clitest.SnapshotAt(t, t.TempDir()))

		var stdout, stderr bytes.Buffer

		code := e.run(t.Context(), []string{
			"assert", "chains", "--org", "acme", "--policy", chains.policy,
			"--trusted-root", chains.root,
		}, &stdout, &stderr)
		if code != command.ExitBlind {
			t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s",
				code, command.ExitBlind, stdout.String(), stderr.String())
		}
	})
}

// TestChainWalkerCountsLinks: a walk answers with the links it verified,
// and with none where it could not read the history or the chain refused.
func TestChainWalkerCountsLinks(t *testing.T) {
	t.Parallel()

	repo := newLinkedRelease(t)
	vpol := enginePolicy(t)
	main := &vpol.Source.ProtectedBranches[0]

	walked := func(bv verify.BundleVerifier, name string) (int, error) {
		git := clitest.GitRemotes(t, map[string]*gittest.Repo{"acme/widget": repo.Repo})(gitfetch.Want{
			Branches: protectedRefs(vpol.Source), NotesRefs: ledgerRefs(vpol.Source),
		}, t.Logf)

		defer command.CloseSession(git, t.Output())

		return chainWalker{vpol: vpol, git: git, bv: bv, log: t.Logf}.Verify(t.Context(), "acme", name, main)
	}

	if links, err := walked(repo.BV, "widget"); links != 2 || err != nil {
		t.Errorf("a chain that verifies = %d, %v, want its 2 links", links, err)
	}

	if links, err := walked(repo.BV, "gone"); links != 0 || err == nil {
		t.Errorf("a repository not there = %d, %v, want none and why", links, err)
	}

	if links, err := walked(attestorBV{}, "widget"); links != 0 || err == nil {
		t.Errorf("a chain that refuses = %d, %v, want none and why", links, err)
	}
}
