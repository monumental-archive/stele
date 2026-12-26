// The file-backed inputs, read and refused before anything verifies.
// Every row breaks one input and names the refusal: an input read wrong is
// the failure that produces a confident verdict over the wrong bytes.

package verifycmd

import (
	"bytes"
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
	"github.com/monumental-archive/stele/internal/policy"
)

// TestVerifyInputRefusals walks every file input of the release modes.
// The trusted-root row runs with the REAL constructor in place, because
// that guard is the only one a scripted verifier hides.
func TestVerifyInputRefusals(t *testing.T) {
	px := clitest.NewInputs(t)

	blank := filepath.Join(t.TempDir(), "blank.sha256")
	if err := os.WriteFile(blank, []byte("\n"+clitest.SubjectSHA+"  app.tar.gz\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	notAManifest := filepath.Join(t.TempDir(), "bad.sha256")
	if err := os.WriteFile(notAManifest, []byte("no two spaces here\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	base := []string{
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", "v1.2.3",
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	}

	undecided := append(slices.Clone(base), "--policy", undecidedPolicy(t))

	cases := []struct {
		name    string
		args    []string
		want    string
		theReal bool // run without the scripted verifier
	}{
		{
			name: "SBOMs for a decision the policy does not declare",
			args: append([]string{"verify", "release", "--subjects", px.Subjects, "--sboms", px.Subjects}, undecided...),
			want: "stele verify release: --sboms names the decision's candidates, and the policy declares no trust.decision\n",
		},
		{
			name: "a plan for a decision the policy does not declare",
			args: append([]string{"verify", "release", "--subjects", px.Subjects, "--inventories", px.Subjects}, undecided...),
			want: "stele verify release: --inventories names the decision's plan, and the policy declares no trust.decision\n",
		},
		{
			name: "a trusted root that is not one",
			args: append([]string{"verify", "vsa", "--subjects", px.Subjects}, base...),
			want: "trusted root", theReal: true,
		},
		{
			name: "an unreadable subject manifest",
			args: append([]string{"verify", "vsa", "--subjects", "/no/such/subjects.sha256"}, base...),
			want: "subjects.sha256",
		},
		{
			name: "a subject manifest that is not one",
			args: append([]string{"verify", "vsa", "--subjects", notAManifest}, base...),
			want: "not a sha256sum record",
		},
		{
			name: "release mode without an sbom manifest",
			args: append([]string{"verify", "release", "--subjects", px.Subjects}, base...),
			want: "--sboms is required",
		},
		{
			name: "an unreadable sbom manifest",
			args: append([]string{
				"verify", "release", "--subjects", px.Subjects, "--sboms", "/no/such/sboms.sha256",
			}, base...),
			want: "sboms.sha256",
		},
		{
			name: "an sbom manifest that is not one",
			args: append([]string{"verify", "release", "--subjects", px.Subjects, "--sboms", notAManifest}, base...),
			want: "not a sha256sum record",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newVerifyEnv(clitest.NewEnv(t))
			if !tc.theReal {
				e = scriptedVerify(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
			}

			var stdout, stderr bytes.Buffer

			if code := e.run(t.Context(), tc.args, &stdout, &stderr); code != command.ExitUsage {
				t.Fatalf("Run = %d, want %d\nstderr: %s", code, command.ExitUsage, stderr.String())
			}

			if !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("stderr = %q, want it to name %q", stderr.String(), tc.want)
			}
		})
	}

	// Blank lines are the manifest format's own noise — sha256sum
	// output ends in one — so they are skipped, not refused.
	t.Run("blank lines in a manifest are skipped", func(t *testing.T) {
		e := scriptedVerify(t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{})

		var stdout, stderr bytes.Buffer

		code := e.run(t.Context(), append([]string{"verify", "vsa", "--subjects", blank}, base...), &stdout, &stderr)
		if code != command.ExitOK {
			t.Fatalf("Run = %d, stderr: %s", code, stderr.String())
		}
	})
}

// undecidedPolicy is the test policy with no release decision declared.
func undecidedPolicy(t *testing.T) string {
	t.Helper()

	const decision = `,
    "decision": {
      "signerWorkflow": "acme/canon/.github/workflows/publish.yml",
      "predicateType": "https://acme.example/attestations/release-decision/v1",
      "requiredConclusion": "OPEN"
    }`

	if strings.Count(clitest.Policy, decision) != 1 {
		t.Fatal("the test policy does not declare the decision this removes")
	}

	return clitest.WritePolicy(t, strings.Replace(clitest.Policy, decision, "", 1))
}

// TestVerifyWalkRefusalSealsTheBranchPopulation: a refused walk still
// reports what it HAD under test — one branch ref — because a
// population of zero would seal CANNOT_JUDGE and hide the refusal.
func TestVerifyWalkRefusalSealsTheBranchPopulation(t *testing.T) {
	e := scriptedVerify(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})

	px := clitest.NewInputs(t)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"verify", "chain", "--json",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--git-dir", t.TempDir(),
	}, &stdout, &stderr)
	if code != command.ExitRefused {
		t.Fatalf("Run = %d, want %d\nstderr: %s", code, command.ExitRefused, stderr.String())
	}

	doc := clitest.DecodeReport(t, stdout.String())
	if doc.Verdict == nil || *doc.Verdict != "FAIL" {
		t.Fatalf("verdict = %v, want FAIL", doc.Verdict)
	}

	if doc.Population == nil || doc.Population.Size == nil || *doc.Population.Size != 1 {
		t.Fatalf("population = %+v, want the one branch ref under walk", doc.Population)
	}
}

// refless is a repository whose ref cannot be resolved: the clone
// opened, the walk cannot start.
type refless struct{}

func (refless) HistoryAt(context.Context, *policy.ProtectedBranch, string) (*chain.History, error) {
	return nil, errNoSuchRef
}

var errNoSuchRef = errors.New("no such ref in this clone")

// TestVerifyWalkRefusesAfterOpening separates the two ways a walk
// fails: the clone that cannot be opened (covered elsewhere) and the
// clone that opens and then refuses. Both must exit as refusals, and
// the second is the one a scripted opener hides.
func TestVerifyWalkRefusesAfterOpening(t *testing.T) {
	e := scriptedVerify(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
	e.walks(refless{})

	px := clitest.NewInputs(t)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"verify", "chain",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--git-dir", "ignored-by-the-seam",
	}, &stdout, &stderr)
	if code != command.ExitRefused || !strings.Contains(stderr.String(), "no such ref") {
		t.Fatalf("Run = %d, stderr %q — want the walk refusal", code, stderr.String())
	}
}

// TestVerifyChainRefusesAnUnqualifiedRef: git would resolve a bare
// branch name, and could resolve it to a tag of the same name. The
// policy protects refs, so a bare name finds no entry, and the refusal
// comes before the repository is opened.
func TestVerifyChainRefusesAnUnqualifiedRef(t *testing.T) {
	e := scriptedVerify(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})

	px := clitest.NewInputs(t)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"verify", "chain", "--ref", "main",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--git-dir", "never-opened",
	}, &stdout, &stderr)

	want := `verify: policy: "main" is not a protected branch — source.protectedBranches declares refs/heads/main`
	if code != command.ExitRefused || !strings.Contains(stderr.String(), want) {
		t.Fatalf("Run = %d, stderr %q — want the ref refusal", code, stderr.String())
	}
}

// TestReadFailureNamesItsFlag: a file that is not there is reported as
// what it is and by the flag that named it.
func TestReadFailureNamesItsFlag(t *testing.T) {
	t.Parallel()

	gone := filepath.Join(t.TempDir(), "gone")
	pin := strings.Repeat("a", 40)
	px := clitest.NewInputs(t)

	coords := []string{"--repo", "acme/widget", "--tag", "v1.2.3", "--policy", px.Policy}
	release := slices.Concat([]string{"verify", "release"}, coords, []string{
		"--trusted-root", px.Root, "--signer-digest", pin, "--machinery-digest", pin,
	})
	repro := slices.Concat([]string{"verify", "repro"}, coords)

	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{
			"--subjects", slices.Concat(release, []string{"--subjects", gone, "--sboms", px.Subjects}),
			"stele verify release: reading the subject manifest (--subjects): open ",
		},
		{
			"--sboms", slices.Concat(release, []string{"--subjects", px.Subjects, "--sboms", gone}),
			"stele verify release: reading the SBOM manifest (--sboms): open ",
		},
		{
			"--inventories",
			slices.Concat(release, []string{"--subjects", px.Subjects, "--sboms", px.Subjects, "--inventories", gone}),
			"stele verify release: reading the inventory plan (--inventories): open ",
		},
		{
			"--released", slices.Concat(repro, []string{"--released", gone, "--rebuilt", px.Subjects}),
			"stele verify repro: released: reading the released manifest (--released): open ",
		},
		{
			"--rebuilt", slices.Concat(repro, []string{
				"--policy", reproPolicy(t), "--released", px.Subjects, "--rebuilt", gone,
			}),
			"stele verify repro: rebuilt: reading the rebuilt manifest (--rebuilt): open ",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := scriptedVerify(t, clitest.ScriptedBV{}, clitest.ScriptedStore{}).ran(t, tt.args)
			if want := tt.want + gone + ": no such file or directory\n"; got.Code != command.ExitUsage ||
				got.Stdout != "" || got.Stderr != want {
				t.Errorf("the run ended %+v, want %d and %q", got, command.ExitUsage, want)
			}
		})
	}
}

// TestVerifyRefusesAnUndeclaredSection: loading is by declared
// obligation, so the smallest document loads everywhere, and each mode
// refuses, by name, the section it needs and the policy does not
// declare.
func TestVerifyRefusesAnUndeclaredSection(t *testing.T) {
	t.Parallel()

	px := clitest.NewInputs(t)
	smallest := clitest.WritePolicy(t, "{"+clitest.MinimalMembers+"}")
	dir, pin := t.TempDir(), strings.Repeat("a", 40)
	repo := []string{"--repo", "acme/widget"}
	trusted := append([]string{"--trusted-root", px.Root}, repo...)
	release := append([]string{"--tag", "v1.0.0", "--machinery-digest", pin}, trusted...)

	for mode, tt := range map[string]struct {
		args []string
		want string
	}{
		modeRelease: {
			append([]string{"--subjects", px.Subjects, "--signer-digest", pin}, release...),
			"the policy declares no build section",
		},
		modeVSA: {
			append([]string{"--subjects", px.Subjects, "--signer-digest", pin}, release...),
			"the policy declares no trust.verdict",
		},
		modeSourceVSA: {
			append([]string{"--git-dir", dir}, release...), "the policy declares no evidence.sourceVerdictBundle",
		},
		modeChain: {append([]string{"--git-dir", dir}, trusted...), "the policy declares no source section"},
		modeRepro: {
			append([]string{"--tag", "v1.0.0", "--released", px.Subjects, "--rebuilt", px.Subjects}, repo...),
			"the policy declares no evidence section",
		},
		modeBase: {[]string{"--ref", "x"}, "declares no evidence.baseImages section"},
	} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()

			got := scriptedVerify(t, clitest.ScriptedBV{}, clitest.ScriptedStore{}).ran(
				t, append([]string{"verify", mode, "--policy", smallest}, tt.args...),
			)
			if got.Code == command.ExitOK || !strings.Contains(got.Stderr, tt.want) {
				t.Errorf("the run ended %+v, want a refusal saying %q", got, tt.want)
			}
		})
	}
}
