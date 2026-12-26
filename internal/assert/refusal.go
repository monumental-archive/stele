package assert

import (
	"github.com/monumental-archive/stele/internal/report"
)

// Refusal seals the report a walk that could not finish still owes.
// The refusal is itself a finding, recorded through the same door
// every other finding passes through — and over an empty population,
// so it seals CANNOT_JUDGE rather than FAIL: infrastructure that
// refused says nothing about the subject.
func Refusal(target, subject, detail string, pop report.Population) *report.Report {
	j := report.NewJournal()
	j.Check(subject, target).Diverged(detail)

	return report.Seal("assert "+target, subject, pop, j, report.NoCanary(), report.NoJudgedSet())
}
