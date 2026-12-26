package clitest_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/tbtest"
)

// TestDecodeReport: a report is read, and output that is not one report is
// refused.
func TestDecodeReport(t *testing.T) {
	t.Parallel()

	doc := clitest.DecodeReport(t, `{"target": "t", "subject": "s", "verdict": "v", "unread": true,
	  "population": {"size": 1, "expected": 2, "source": "o", "detail": "d"},
	  "facts": [{"name": "n", "value": "w"}],
	  "findings": [{"subject": "f", "assertion": "a", "detail": "e"}]}`)

	read := []string{*doc.Target, *doc.Subject, *doc.Verdict, *doc.Population.Source, *doc.Population.Detail}
	for _, f := range doc.Facts {
		read = append(read, f.Name, f.Value)
	}

	for _, f := range doc.Findings {
		read = append(read, f.Subject, f.Assertion, f.Detail)
	}

	if want := []string{"t", "s", "v", "o", "d", "n", "w", "f", "a", "e"}; !slices.Equal(read, want) ||
		*doc.Population.Size != 1 || *doc.Population.Expected != 2 {
		t.Errorf("DecodeReport read %q and %+v, want %q", read, doc.Population, want)
	}

	got := tbtest.Refused(t, "", func(tb testing.TB) { tb.Helper(); clitest.DecodeReport(tb, "PASS") })
	if len(got.Said) != 1 || !strings.HasPrefix(got.Said[0], "stdout is not one JSON report: ") ||
		!strings.HasSuffix(got.Said[0], "\nstdout: PASS") || got.Blamed != "" {
		t.Errorf("refused %+v, want the output at the call", got)
	}
}
