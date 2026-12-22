// The refusals of an assert target's inputs, each held whole: the one
// line, naming the target that read the input, and the exit code
// (stele#592).

package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/verify"
)

// noGitSaid is the fetch's refusal of a machine with no git.
const noGitSaid = "gitfetch: git is not installed — stele reads git objects with git 2.44.0 or newer"

// withoutGit hands the environment's commands a machine with no git.
func (e *env) withoutGit(t *testing.T) {
	t.Helper()

	e.newGitSession = func(want gitfetch.Want, log func(string, ...any)) *gitfetch.Session {
		return &gitfetch.Session{
			Fetcher: &gitfetch.Fetcher{Git: filepath.Join(t.TempDir(), "no-git")}, Want: want, Log: log,
		}
	}
}

// TestADebtFileIsRefusedInTheTargetsName: every target opens its debt
// file through one loader, and the refusal names the target.
func TestADebtFileIsRefusedInTheTargetsName(t *testing.T) {
	setImageFactsEnv(t, `{"rev": "abc"}`)

	// A path that is there and is no file: neither debt nor its absence.
	debt := t.TempDir()

	snap, evidence := evidenceSnapshot(t)
	blastSnap, blast, vex := blastSnapshot(t)
	plans, plan := writePlansFixtures(t, `[{"class": "wasm-npm", "doc": "sbom-npm-lab-wasm"}]`)
	permissions, tree := permissionsCheckout(t, permissionsCLIGrantingCaller)
	pub := newPubFixture(t)
	world := newTestEnv(t)
	tags := tagsWorld(t, world)
	_, chains, root := chainsWorld(t, newTestEnv(t))

	for _, tt := range []struct {
		target string
		args   []string
	}{
		{targetImageFacts, nil},
		{targetEvidence, []string{"--org", "acme", "--policy", evidence, "--snapshot", snap}},
		{targetBlastRadius, []string{"--org", "acme", "--policy", blast, "--vex", vex, "--snapshot", blastSnap}},
		{targetPlans, []string{"--policy", plans, "--classes", "wasm-npm", "--machinery-version", "1.43.0"}},
		{targetPermissions, []string{"--policy", permissions, "--tree", tree}},
		{targetPublished, []string{
			"--policy", pub.policy, "--repo", "acme/widget", "--subjects", pub.subjects, "--package", ".tgz=@acme/widget@1.0.0",
		}},
		{targetTags, []string{"--repo", "acme/widget", "--policy", tags, "--trusted-root", root}},
		{targetChains, []string{"--repo", "acme/lab", "--policy", chains, "--trusted-root", root}},
	} {
		t.Run(tt.target, func(t *testing.T) {
			e := newTestEnv(t)
			e.proves(attestorBV{})
			e.provesTags(scriptedTagVerifier{})

			args := append([]string{"assert", tt.target, "--debt", debt}, tt.args...)
			if tt.target == targetPlans {
				args = append(args, plan)
			}

			refusedAsUsage(t, e, args, "stele assert "+tt.target+": read "+debt+": is a directory\n")
		})
	}
}

// refusedAsUsage runs one command line and holds it to a usage refusal
// of exactly that text.
func refusedAsUsage(t *testing.T, e *env, args []string, want string) {
	t.Helper()

	var stdout, stderr bytes.Buffer

	if code := runIn(t, e, args, &stdout, &stderr); code != exitUsage || stderr.String() != want {
		t.Fatalf("exit = %d, stdout %q, stderr %q, want %d and %q",
			code, stdout.String(), stderr.String(), exitUsage, want)
	}
}

// TestAnAssertInputIsRefusedBeforeTheWalk: what a walk needs and cannot
// have is a wrong invocation, said in the target's own name.
func TestAnAssertInputIsRefusedBeforeTheWalk(t *testing.T) {
	t.Parallel()

	bare := writePolicy(t, `{`+minimalMembers+`}`)
	_, chains, root := chainsWorld(t, newTestEnv(t))
	deep := stageDeep(t, nil)
	tags := tagsPolicy(t)

	noVerifier := func(t *testing.T, e *env) {
		t.Helper()

		e.newBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return nil, errors.New("no verifier") }
	}
	noGit := func(t *testing.T, e *env) {
		t.Helper()

		e.withoutGit(t)
	}

	for _, tt := range []struct {
		name string
		set  func(t *testing.T, e *env)
		args []string
		want string
	}{
		{
			name: "evidence, no evidence section", args: []string{"evidence", "--org", "acme", "--policy", bare},
			want: "the policy declares no evidence section",
		},
		{
			name: "plans, no evidence section",
			args: []string{"plans", "--classes", "a", "--machinery-version", "1.0.0", "--policy", bare},
			want: "the policy declares no evidence section",
		},
		{name: "evidence at full depth, no git", set: noGit, args: deep.args[1:], want: noGitSaid},
		{name: "evidence at full depth, no verifier", set: noVerifier, args: deep.args[1:], want: "no verifier"},
		{
			name: "tags, no git", set: noGit,
			args: []string{"tags", "--repo", "acme/widget", "--policy", tags, "--trusted-root", root},
			want: noGitSaid,
		},
		{
			name: "chains, no root",
			args: []string{"chains", "--repo", "acme/lab", "--policy", chains, "--trusted-root", "/no/such/root.json"},
			want: "trust: read trusted root: open /no/such/root.json: no such file or directory",
		},
		{
			name: "chains, no verifier", set: noVerifier,
			args: []string{"chains", "--repo", "acme/lab", "--policy", chains, "--trusted-root", root}, want: "no verifier",
		},
		{
			name: "chains, no git", set: noGit,
			args: []string{"chains", "--repo", "acme/lab", "--policy", chains, "--trusted-root", root},
			want: noGitSaid,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := newTestEnv(t)
			e.proves(attestorBV{})
			e.provesTags(scriptedTagVerifier{})

			if tt.set != nil {
				tt.set(t, e)
			}

			refusedAsUsage(t, e, append([]string{"assert"}, tt.args...), "stele assert "+tt.args[0]+": "+tt.want+"\n")
		})
	}
}

// TestADocumentThatWillNotRender: the encoder's own failure is the
// output's, naming the flag like one that could not be placed.
func TestADocumentThatWillNotRender(t *testing.T) {
	t.Parallel()

	torn := errors.New("torn")

	err := writeDoc("--out", filepath.Join(t.TempDir(), "doc.json"), func(io.Writer) error { return torn })

	var output outputError
	if !errors.As(err, &output) || !errors.Is(err, torn) || err.Error() != "--out: torn" {
		t.Fatalf("writeDoc = %v, want an output error naming the flag", err)
	}
}

// TestADocumentTheDiskRefuses: a file that is closed under the writer
// cannot be closed again, and what was written is not vouched for.
func TestADocumentTheDiskRefuses(t *testing.T) {
	t.Parallel()

	err := writeDoc("--out", filepath.Join(t.TempDir(), "doc.json"), func(w io.Writer) error {
		f, ok := w.(*os.File)
		if !ok {
			return errors.New("not a file")
		}

		return f.Close()
	})

	var output outputError
	if !errors.As(err, &output) || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("writeDoc = %v, want the close failure as an output error", err)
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

// TestAFetchDirectoryThatStaysIsSaid: a walk that could not judge says
// why, then what it could not clean up, then that it could not judge.
// The first run, whose directory goes, is what the second is held to.
func TestAFetchDirectoryThatStaysIsSaid(t *testing.T) {
	tmp := t.TempDir()
	e := newTestEnv(t)
	policy := writePolicy(t, strings.Replace(mustRead(t, tagsWorld(t, e)),
		`"epochs": {"widget": "v0.1.0"}`, `"epochs": {"widget": "v0.1.0", "zone": "v0.1.0"}`, 1))
	root := stageFile(t, filepath.Join(t.TempDir(), "root.json"), `{}`)

	// widget is fetched and judged; zone is not there to fetch.
	e.reads(&levelForge{repos: []string{"widget", "zone"}})
	e.provesTags(scriptedTagVerifier{})
	t.Setenv("TMPDIR", tmp)

	blind := func() string {
		var stdout, stderr bytes.Buffer

		code := runIn(t, e, []string{
			"assert", "tags", "--org", "acme", "--policy", policy, "--trusted-root", root,
		}, &stdout, &stderr)
		if code != exitBlind {
			t.Fatalf("exit = %d, want %d\nstdout: %s\nstderr: %s", code, exitBlind, stdout.String(), stderr.String())
		}

		return stderr.String()
	}

	const verdict = "stele assert: the run could not see enough to judge\n"

	cause, found := strings.CutSuffix(blind(), verdict)
	if !found || cause == "" {
		t.Fatalf("stderr = %q%q, want a cause and the verdict", cause, verdict)
	}

	holding := &holdingTagVerifier{t: t, tmp: tmp}
	e.provesTags(holding)

	got := blind()
	want := cause + "gitfetch: removing " + filepath.Dir(holding.held) + ": unlinkat " + holding.held +
		"/file: permission denied\n" + verdict

	if got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}
