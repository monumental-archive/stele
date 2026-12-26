package releaseinputs_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/cli/releaseinputs"
	"github.com/monumental-archive/stele/internal/policy"
)

// TestRefuseUndecided: a decision's input is refused by its own flag where
// no decision is declared, and is nobody's business where one is.
func TestRefuseUndecided(t *testing.T) {
	t.Parallel()

	undecided := &policy.Policy{Trust: &policy.Trust{}}
	decided := &policy.Policy{Trust: &policy.Trust{Decision: &policy.DecisionTrust{}}}

	sboms := func(value string) releaseinputs.DecisionInput {
		return releaseinputs.DecisionInput{Flag: "--sboms", Value: value, States: releaseinputs.DecisionCandidates}
	}
	plan := releaseinputs.DecisionInput{Flag: "--inventories", Value: "x", States: releaseinputs.DecisionPlan}

	for _, tt := range []struct {
		name   string
		policy *policy.Policy
		inputs []releaseinputs.DecisionInput
		want   string
	}{
		{"declared, and given", decided, []releaseinputs.DecisionInput{sboms("x"), plan}, ""},
		{"undeclared, and not given", undecided, []releaseinputs.DecisionInput{sboms("")}, ""},
		{
			"undeclared, and given", undecided,
			[]releaseinputs.DecisionInput{sboms("x"), plan},
			"--sboms names the decision's candidates, and the policy declares no trust.decision",
		},
		{
			"undeclared, and the second given", undecided,
			[]releaseinputs.DecisionInput{sboms(""), plan},
			"--inventories names the decision's plan, and the policy declares no trust.decision",
		},
	} {
		if got := refusal(releaseinputs.RefuseUndecided(tt.policy, tt.inputs...)); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}
