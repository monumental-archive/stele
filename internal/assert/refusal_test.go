package assert_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/report"
)

// TestRefusalSealsCannotJudge: a walk that could not finish says why, in
// its target's name and about its subject, and never as a failure of
// that subject.
func TestRefusalSealsCannotJudge(t *testing.T) {
	t.Parallel()

	rep := assert.Refusal("tags", "acme", "the forge is down", report.PopulationFromListing(0, "walk incomplete"))
	if rep.Verdict() != report.VerdictCannotJudge || rep.Target() != "assert tags" {
		t.Errorf("Refusal = %s of %q, want CANNOT_JUDGE of assert tags", rep.Verdict(), rep.Target())
	}

	got := rep.Findings()
	if len(got) != 1 || got[0].Subject != "acme" || got[0].Assertion != "tags" || got[0].Detail != "the forge is down" {
		t.Errorf("findings = %+v, want the one refusal", got)
	}
}
