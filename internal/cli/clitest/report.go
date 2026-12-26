package clitest

import (
	"testing"

	"github.com/monumental-archive/stele/internal/jsonx"
)

// Report is the document --json writes, as a reader of it sees it.
type Report struct {
	Target     *string `json:"target"`
	Subject    *string `json:"subject"`
	Verdict    *string `json:"verdict"`
	Population *struct {
		Size     *int    `json:"size"`
		Expected *int    `json:"expected"`
		Source   *string `json:"source"`
		Detail   *string `json:"detail"`
	} `json:"population"`
	Facts []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"facts"`
	Findings []struct {
		Subject   string `json:"subject"`
		Assertion string `json:"assertion"`
		Detail    string `json:"detail"`
	} `json:"findings"`
}

// DecodeReport reads the one report a run wrote to stdout.
func DecodeReport(tb testing.TB, stdout string) *Report {
	tb.Helper()

	doc, err := jsonx.DecodeForeign[Report]([]byte(stdout))
	if err != nil {
		tb.Fatalf("stdout is not one JSON report: %v\nstdout: %s", err, stdout)
	}

	return doc
}

// Fact is the value of one named fact, "" when the report has none.
func (r *Report) Fact(name string) string {
	for _, f := range r.Facts {
		if f.Name == name {
			return f.Value
		}
	}

	return ""
}
