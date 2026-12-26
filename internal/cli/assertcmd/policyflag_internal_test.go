package assertcmd

import (
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/policyfile"
)

// policyDocument loads a document through the one loader.
func policyDocument(t *testing.T, doc string) *policyfile.Document {
	t.Helper()

	d, err := policyfile.Load([]byte(doc))
	if err != nil {
		t.Fatalf("the policy fixture does not load: %v", err)
	}

	return d
}

// auditPolicy is the sections of a document the audits read.
func auditPolicy(t *testing.T, doc string) *assert.Policy {
	t.Helper()

	return policyDocument(t, doc).Assert()
}

// enginePolicy is the sections of the test document the verify engine
// reads.
func enginePolicy(t *testing.T) *policy.Policy {
	t.Helper()

	return policyDocument(t, clitest.Policy).Verify()
}

// TestTargetsRefuseAnUndeclaredSection: loading is by declared
// obligation, so the smallest document loads everywhere, and each target
// refuses, by name, the section it needs and the policy does not declare.
func TestTargetsRefuseAnUndeclaredSection(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	smallest := clitest.WritePolicy(t, "{"+clitest.MinimalMembers+"}")
	px := clitest.NewInputs(t)
	repo := []string{"--repo", "acme/widget"}
	trusted := append([]string{"--trusted-root", px.Root}, repo...)

	for _, tt := range []struct {
		target string
		args   []string
		want   string
	}{
		{"evidence", repo, "the policy declares no evidence section"},
		{
			"plans",
			[]string{"--classes", "a"},
			"the policy declares no evidence section",
		},
		{"tags", trusted, "the policy declares no tags section"},
		{"chains", trusted, "the policy declares no chains section"},
		{"permissions", nil, "the policy declares no permissions section"},
		{
			"signer-certificates",
			append([]string{"--checkpoint", dir + "/cp"}, trusted...),
			"the policy declares no signerCertificates section",
		},
		{
			"published",
			append([]string{"--subjects", px.Subjects}, repo...),
			"the policy declares no published section — which registry serves which file is the policy's to say",
		},
	} {
		t.Run(tt.target, func(t *testing.T) {
			t.Parallel()

			args := slices.Concat([]string{"assert", tt.target, "--policy", smallest}, tt.args)

			e := newAssertEnv(clitest.NewEnv(t))
			e.proves(attestorBV{})

			refusedAsUsage(t, e, args, "stele assert "+tt.target+": "+tt.want+"\n")
		})
	}
}

// TestBlastRadiusCannotJudgeAnUndeclaredSection: this target's section is
// asked for by its engine, so the run seals a report that says it is not
// there.
func TestBlastRadiusCannotJudgeAnUndeclaredSection(t *testing.T) {
	t.Parallel()

	const undeclared = "assert: the policy declares no blastRadius section"

	got := newAssertEnv(clitest.NewEnv(t)).ran(t, []string{
		"assert", "blast-radius", "--repo", "acme/widget", "--vex", t.TempDir(),
		"--policy", clitest.WritePolicy(t, "{"+clitest.MinimalMembers+"}"),
	})
	want := clitest.Ran{
		Code:   command.ExitBlind,
		Stdout: "assert: acme/widget: blast-radius: " + undeclared + "\nassert: CANNOT_JUDGE\n",
		Stderr: undeclared + "\nstele assert: the run could not see enough to judge\n",
	}

	if got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
}
