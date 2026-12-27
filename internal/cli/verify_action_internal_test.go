// The verify action's command line, run as the action writes it: a flag
// stele renames is a red build here, not a refusal in the workflows that
// use the action (stele#386).

package cli

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/policyfile"
)

// actionStep is what the test reads of one step of a composite action.
type actionStep struct {
	Run string            `yaml:"run"`
	Env map[string]string `yaml:"env"`
}

// steleSteps is every step of the verify action that gives stele a
// command.
func steleSteps(tb testing.TB) []actionStep {
	tb.Helper()

	var action struct {
		Runs struct {
			Steps []actionStep `yaml:"steps"`
		} `yaml:"runs"`
	}

	const path = "../../actions/verify/action.yml"
	if err := yaml.Unmarshal([]byte(clitest.MustRead(tb, path)), &action); err != nil {
		tb.Fatalf("%s: %v", path, err)
	}

	steps := slices.DeleteFunc(action.Runs.Steps, func(s actionStep) bool { return !steleLine.MatchString(s.Run) })
	if len(steps) == 0 {
		tb.Fatalf("%s gives stele no command", path)
	}

	return steps
}

// TestTheVerifyActionsCommandRuns: every stele line of the action's run
// blocks is an invocation stele takes, in each mode, with the subjects
// given and without. Each step runs under the env it declares, so a
// variable the script reads and the step does not set fails too.
func TestTheVerifyActionsCommandRuns(t *testing.T) {
	const (
		policyFile = "a policy.json"
		subjects   = "the subjects.txt"
	)

	steps := steleSteps(t)
	files := map[string]string{
		policyFile: clitest.MustRead(t, clitest.EvidenceSnapshot(t, nil).Policy),
		subjects:   strings.Repeat("a", 64) + "  tool.tar.gz\n",
	}

	for _, mode := range []string{"release", "vsa"} {
		for _, given := range []string{"", subjects} {
			t.Run(mode+" "+given, func(t *testing.T) {
				// What the runner makes of each expression the steps' env
				// holds, for a policy in the caller's workspace.
				expressions := strings.NewReplacer(
					"${{ inputs.token }}", "",
					"${{ inputs.mode }}", mode,
					"${{ inputs.repository }}", "acme/widget",
					"${{ inputs.tag }}", "v1.2.3",
					"${{ inputs.policy-repository != '' && '.stele-policy/' || '' }}", "",
					"${{ inputs.policy-path }}", policyFile,
					"${{ inputs.subjects }}", given,
				)

				want := []string{"verify", mode, "--policy", policyFile, "--repo", "acme/widget", "--tag", "v1.2.3"}
				if given != "" {
					want = append(want, "--subjects", given)
				}

				for _, step := range steps {
					vars := []string{
						"RUNNER_TEMP=" + t.TempDir(), "GITHUB_STEP_SUMMARY=summary.md", "GITHUB_OUTPUT=output.txt",
					}
					for name, value := range step.Env {
						vars = append(vars, name+"="+expressions.Replace(value))
					}

					for _, got := range holdScript(t, step.Run, files, vars...) {
						if !slices.Equal(got, want) {
							t.Errorf("the action runs stele %q, want %q", got, want)
						}
					}
				}
			})
		}
	}
}

// TestTheHarnessPoliciesLoad: the policies verify-action.yml names are
// ones this build reads, and the one that must refuse the release
// differs from the one that must pass it in the refs it admits and in
// nothing else, so the ref is what its refusal is about.
func TestTheHarnessPoliciesLoad(t *testing.T) {
	t.Parallel()

	load := func(name string) *policyfile.Document {
		doc, err := policyfile.Load([]byte(clitest.MustRead(t, "../../actions/verify/testdata/"+name)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		return doc
	}

	passes, refuses := load("outside-release.policy.json"), load("other-ref.policy.json")

	if reflect.DeepEqual(passes.Build.Refs, refuses.Build.Refs) {
		t.Errorf("both policies admit %v", passes.Build.Refs)
	}

	refuses.Build.Refs = passes.Build.Refs
	if !reflect.DeepEqual(passes, refuses) {
		t.Errorf("the policies differ in more than build.refs:\n%+v\n%+v", passes, refuses)
	}
}
