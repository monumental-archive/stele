package osv_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/osv"
)

// TestReadReport: every advisory the scanner printed is a finding, a
// clean scan has none, and what is not a report is refused rather than
// read as one of those. The recorded report is osv-scanner 2.8.0's over
// an inventory of two packages, 2026-12-26, without the advisories' prose.
func TestReadReport(t *testing.T) {
	t.Parallel()

	recorded, err := os.ReadFile(filepath.Join("testdata", "report.json"))
	if err != nil {
		t.Fatal(err)
	}

	text := func(advisory string) osv.Finding {
		return osv.Finding{
			Advisory: advisory, Ecosystem: "Go", Package: "golang.org/x/text", Version: "0.3.7", Fixable: true,
		}
	}

	for _, tt := range []struct {
		name, printed string
		want          []osv.Finding
		refused       string
	}{
		{
			name: "a recorded report", printed: string(recorded),
			want: []osv.Finding{
				// Nobody fixed it: the crate is unmaintained.
				{Advisory: "RUSTSEC-2021-0127", Ecosystem: "crates.io", Package: "serde_cbor", Version: "0.11.2"},
				text("GO-2022-1059"), text("GO-2026-5970"), text("GO-2026-6629"), text("GHSA-69ch-w2m2-3vjp"),
			},
		},
		{name: "a clean scan", printed: `{"results": []}`},
		{
			name: "no JSON", printed: "not json",
			refused: "osv: the scanner's report: jsonx: decode: ",
		},
		{name: "no results", printed: "{}", refused: "osv: the scanner's report has no results field"},
		{
			name: "results that are none", printed: `{"results": null}`,
			refused: "osv: the scanner's report has no results field",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			report, err := osv.ReadReport([]byte(tt.printed))

			if tt.refused != "" {
				if report != nil || err == nil || !strings.HasPrefix(err.Error(), tt.refused) {
					t.Fatalf("ReadReport = %v, %v, want it refused with %q", report, err, tt.refused)
				}

				return
			}

			if err != nil || !slices.Equal(report.Findings, tt.want) {
				t.Errorf("ReadReport = %+v, %v, want %+v", report, err, tt.want)
			}
		})
	}
}
