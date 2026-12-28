// Fuzz targets for the workflow reader (#510): the files are other
// repositories', and so is every reference they call. The seeds are the
// workflow files recorded under internal/assert, whose SOURCE.md says
// where they came from, and the references their own jobs call.

package workflow_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/testfile"
	"github.com/monumental-archive/stele/internal/workflow"
)

// capturedFiles matches the recorded workflow files. Shared with
// internal/assert rather than copied: one capture, one record.
const capturedFiles = "../assert/testdata/signer-certificates/contents/*/*.yml.txt"

func FuzzWorkflowParse(f *testing.F) {
	for _, content := range testfile.Glob(f, capturedFiles) {
		f.Add(content)
	}

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := workflow.Parse(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzParseRef(f *testing.F) {
	for _, content := range testfile.Glob(f, capturedFiles) {
		doc, err := workflow.Parse(content)
		if err != nil {
			f.Fatal(err)
		}

		for _, job := range doc.Jobs {
			f.Add(job.Uses)
		}
	}

	f.Add("docker://alpine:3")
	f.Add("actions/checkout@v5")
	f.Add("acme//ci.yml@main")
	f.Add("$/.github/workflows/ci.yml")

	f.Fuzz(func(_ *testing.T, uses string) {
		if _, err := workflow.ParseRef(uses); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
