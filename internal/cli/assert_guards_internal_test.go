// The refusals of an assert target's inputs, each held whole: the one
// line, naming the target that read the input, and the exit code
// (stele#592).

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/verify"
)

// noGitSaid is the fetch's refusal of a machine with no git.
const noGitSaid = "gitfetch: git is not installed — stele reads git objects with git 2.44.0 or newer"

// withoutGit hands the environment's commands a machine with no git.
func (e *assertEnv) withoutGit(t *testing.T) {
	t.Helper()

	e.NewGitSession = func(want gitfetch.Want, log func(string, ...any)) *gitfetch.Session {
		return &gitfetch.Session{
			Fetcher: &gitfetch.Fetcher{Git: filepath.Join(t.TempDir(), "no-git")}, Want: want, Log: log,
		}
	}
}

// TestADebtFileIsRefusedInTheTargetsName: every target opens its debt
// file through one loader, and the refusal names the target.
func TestADebtFileIsRefusedInTheTargetsName(t *testing.T) {
	// A path that is there and is no file: neither debt nor its absence.
	debt := t.TempDir()

	snap := evidenceSnapshot(t)
	blast := blastSnapshot(t)
	plans := writePlansFixtures(t, `[{"class": "wasm-npm", "doc": "sbom-npm-lab-wasm"}]`)
	checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)
	pub := newPubFixture(t)
	world := newAssertEnv(clitest.NewEnv(t))
	tags := tagsWorld(t, world)
	chains := chainsWorld(t, newAssertEnv(clitest.NewEnv(t)))

	for _, tt := range []struct {
		target string
		args   []string
	}{
		{targetImageFacts, nil},
		{targetEvidence, []string{"--org", "acme", "--policy", snap.Policy, "--snapshot", snap.Dir}},
		{targetBlastRadius, []string{"--org", "acme", "--policy", blast.Policy, "--vex", blast.vex, "--snapshot", blast.Dir}},
		{targetPlans, []string{"--policy", plans.policy, "--classes", "wasm-npm"}},
		{targetPermissions, []string{"--policy", checkout.policy, "--tree", checkout.root}},
		{targetPublished, []string{
			"--policy", pub.policy, "--repo", "acme/widget", "--subjects", pub.subjects, "--package", ".tgz=@acme/widget@1.0.0",
		}},
		{targetTags, []string{"--repo", "acme/widget", "--policy", tags, "--trusted-root", chains.root}},
		{targetChains, []string{"--repo", "acme/lab", "--policy", chains.policy, "--trusted-root", chains.root}},
	} {
		t.Run(tt.target, func(t *testing.T) {
			e := newAssertEnv(clitest.NewEnv(t))
			withVerifier(e.Env, attestorBV{})
			e.provesTags(scriptedTagVerifier{})
			e.handsFacts(`{"rev": "abc"}`)

			args := append([]string{"assert", tt.target, "--debt", debt}, tt.args...)
			if tt.target == targetPlans {
				args = append(args, plans.plan)
			}

			refusedAsUsage(t, e, args, "stele assert "+tt.target+": reading the debt file (--debt, or the policy's debtFile): "+
				"read "+debt+": is a directory\n")
		})
	}
}

// refusedAsUsage runs one command line and holds it to a usage refusal
// of exactly that text.
func refusedAsUsage(t *testing.T, e *assertEnv, args []string, want string) {
	t.Helper()

	var stdout, stderr bytes.Buffer

	if code := e.run(t.Context(), args, &stdout, &stderr); code != command.ExitUsage || stderr.String() != want {
		t.Fatalf("exit = %d, stdout %q, stderr %q, want %d and %q",
			code, stdout.String(), stderr.String(), command.ExitUsage, want)
	}
}

// TestAnAssertInputIsRefusedBeforeTheWalk: what a walk needs and cannot
// have is a wrong invocation, said in the target's own name.
func TestAnAssertInputIsRefusedBeforeTheWalk(t *testing.T) {
	t.Parallel()

	bare := clitest.WritePolicy(t, `{`+clitest.MinimalMembers+`}`)
	chains := chainsWorld(t, newAssertEnv(clitest.NewEnv(t)))
	deep := stageDeep(t, nil)
	tags := tagsPolicy(t)

	noVerifier := func(t *testing.T, e *assertEnv) {
		t.Helper()

		e.NewBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return nil, errors.New("no verifier") }
	}
	noGit := func(t *testing.T, e *assertEnv) {
		t.Helper()

		e.withoutGit(t)
	}

	for _, tt := range []struct {
		name string
		set  func(t *testing.T, e *assertEnv)
		args []string
		want string
	}{
		{
			name: "evidence, no evidence section", args: []string{"evidence", "--org", "acme", "--policy", bare},
			want: "the policy declares no evidence section",
		},
		{
			name: "plans, no evidence section",
			args: []string{"plans", "--classes", "a", "--policy", bare},
			want: "the policy declares no evidence section",
		},
		{name: "evidence, no policy", args: []string{"evidence", "--org", "acme"}, want: "--policy is required"},
		{
			name: "blast-radius, no policy", args: []string{"blast-radius", "--org", "acme", "--vex", t.TempDir()},
			want: "--policy is required",
		},
		{name: "tags, no policy", args: []string{"tags", "--org", "acme"}, want: "--policy is required"},
		{name: "evidence at full depth, no git", set: noGit, args: deep.args[1:], want: noGitSaid},
		{name: "evidence at full depth, no verifier", set: noVerifier, args: deep.args[1:], want: "no verifier"},
		{
			name: "tags, no git", set: noGit,
			args: []string{"tags", "--repo", "acme/widget", "--policy", tags, "--trusted-root", chains.root},
			want: noGitSaid,
		},
		{
			name: "chains, no root",
			args: []string{"chains", "--repo", "acme/lab", "--policy", chains.policy, "--trusted-root", "/no/such/root.json"},
			want: "trust: read trusted root: open /no/such/root.json: no such file or directory",
		},
		{
			name: "chains, no verifier", set: noVerifier,
			args: []string{"chains", "--repo", "acme/lab", "--policy", chains.policy, "--trusted-root", chains.root},
			want: "no verifier",
		},
		{
			name: "chains, no git", set: noGit,
			args: []string{"chains", "--repo", "acme/lab", "--policy", chains.policy, "--trusted-root", chains.root},
			want: noGitSaid,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := newAssertEnv(clitest.NewEnv(t))
			withVerifier(e.Env, attestorBV{})
			e.provesTags(scriptedTagVerifier{})

			if tt.set != nil {
				tt.set(t, e)
			}

			refusedAsUsage(t, e, append([]string{"assert"}, tt.args...), "stele assert "+tt.args[0]+": "+tt.want+"\n")
		})
	}
}

// holdingTagVerifier accepts every signature, and leaves something in
// the fetch directory under tmp that cannot be removed.
type holdingTagVerifier struct {
	scriptedTagVerifier

	t    *testing.T
	tmp  string
	held string
}

func (v *holdingTagVerifier) Verify(ctx context.Context, payload, sig []byte, floor string) (assert.TagProof, error) {
	v.t.Helper()

	dirs, err := filepath.Glob(filepath.Join(v.tmp, "stele-git-*"))
	if err != nil || len(dirs) != 1 {
		v.t.Fatalf("fetch directories = %q, %v, want the one", dirs, err)
	}

	v.held = filepath.Join(dirs[0], "held")
	if err := os.MkdirAll(filepath.Join(v.held, "file"), 0o700); err != nil {
		v.t.Fatal(err)
	}

	mode := func(m os.FileMode) {
		if err := os.Chmod(v.held, m); err != nil {
			v.t.Fatal(err)
		}
	}

	mode(0o500)
	v.t.Cleanup(func() { mode(0o700) })

	return v.scriptedTagVerifier.Verify(ctx, payload, sig, floor)
}

// TestAFetchDirectoryThatStaysIsSaid: what a walk could not clean up is
// said beside its failure, which is written when the walk has returned.
// The first run, whose directory goes, is what the second is held to.
func TestAFetchDirectoryThatStaysIsSaid(t *testing.T) {
	tmp := t.TempDir()
	e := newAssertEnv(clitest.NewEnv(t))
	tagsWorld(t, e)

	policy := tagsPolicy(t)
	root := clitest.Place(t, filepath.Join(t.TempDir(), "root.json"), `{}`)

	// widget is fetched and judged; zone is not there to fetch.
	withForge(e.Env, &levelForge{repos: []string{"widget", "zone"}})
	e.provesTags(scriptedTagVerifier{})
	t.Setenv("TMPDIR", tmp)

	blind := func() string {
		var stdout, stderr bytes.Buffer

		code := e.run(t.Context(), []string{
			"assert", "tags", "--org", "acme", "--policy", policy, "--trusted-root", root,
		}, &stdout, &stderr)
		if code != command.ExitBlind {
			t.Fatalf("exit = %d, want %d\nstdout: %s\nstderr: %s", code, command.ExitBlind, stdout.String(), stderr.String())
		}

		return stderr.String()
	}

	failure := blind()

	holding := &holdingTagVerifier{t: t, tmp: tmp}
	e.provesTags(holding)

	got := blind()
	want := "gitfetch: removing " + filepath.Dir(holding.held) + ": unlinkat " + holding.held +
		"/file: permission denied\n" + failure

	if got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}
