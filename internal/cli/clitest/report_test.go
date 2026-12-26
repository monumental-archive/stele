package clitest_test

import (
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/tbtest"
)

// TestDecodeReport: a report is read, a fact of it is found by name, and
// output that is not one report is refused.
func TestDecodeReport(t *testing.T) {
	t.Parallel()

	doc := clitest.DecodeReport(t, `{"verdict": "PASS", "facts": [{"name": "a", "value": "1"},`+
		` {"name": "b", "value": "2"}], "unread": true}`)
	if doc.Verdict == nil || *doc.Verdict != "PASS" || doc.Subject != nil {
		t.Errorf("DecodeReport = %+v", doc)
	}

	for name, want := range map[string]string{"a": "1", "b": "2", "c": ""} {
		if got := doc.Fact(name); got != want {
			t.Errorf("Fact(%q) = %q, want %q", name, got, want)
		}
	}

	got := tbtest.Refused(t, "", func(tb testing.TB) { tb.Helper(); clitest.DecodeReport(tb, "PASS") })
	if len(got.Said) != 1 || !strings.HasPrefix(got.Said[0], "stdout is not one JSON report: ") ||
		!strings.HasSuffix(got.Said[0], "\nstdout: PASS") || got.Blamed != "" {
		t.Errorf("refused %+v, want the output at the call", got)
	}
}
