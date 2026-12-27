package releaseinputs_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/cli/releaseinputs"
)

// TestRefuseUndecided: a decision's input is refused by its own flag, the
// first that was given.
func TestRefuseUndecided(t *testing.T) {
	t.Parallel()

	sboms := func(value string) releaseinputs.DecisionInput {
		return releaseinputs.DecisionInput{Flag: "--sboms", Value: value, States: releaseinputs.DecisionCandidates}
	}
	plan := releaseinputs.DecisionInput{Flag: "--inventories", Value: "x", States: releaseinputs.DecisionPlan}

	for _, tt := range []struct {
		name   string
		inputs []releaseinputs.DecisionInput
		want   string
	}{
		{"none given", []releaseinputs.DecisionInput{sboms("")}, ""},
		{
			"both given",
			[]releaseinputs.DecisionInput{sboms("x"), plan},
			"--sboms names the decision's candidates, and the policy declares no trust.decision",
		},
		{
			"the second given",
			[]releaseinputs.DecisionInput{sboms(""), plan},
			"--inventories names the decision's plan, and the policy declares no trust.decision",
		},
	} {
		if got := refusal(releaseinputs.RefuseUndecided(tt.inputs...)); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}
