package releaseinputs

import (
	"fmt"

	"github.com/monumental-archive/stele/internal/policy"
)

// DecisionInput is one flag that states part of what a release decision is
// judged over: its candidates, or its plan.
type DecisionInput struct {
	Flag, Value, States string
}

// The two parts a flag may state.
const (
	DecisionCandidates = "candidates"
	DecisionPlan       = "plan"
)

// RefuseUndecided refuses an input to a decision the policy does not
// declare: nothing would read it, and the caller who gave it expects a
// judgment that is not made.
func RefuseUndecided(p *policy.Policy, inputs ...DecisionInput) error {
	if p.Trust.Decision != nil {
		return nil
	}

	for _, in := range inputs {
		if in.Value != "" {
			return fmt.Errorf("%s names the decision's %s, and the policy declares no trust.decision", in.Flag, in.States)
		}
	}

	return nil
}
