// The checksum cross-check (stele#219): a release's two pinning
// documents describe the same bytes, or the walk says so. Every guard
// branch is here, because the ways this check must stay SILENT — a
// name only one document carries, a checksum manifest that would not
// read — are exactly the ways a
// cross-check turns into a second source of noise over sound
// releases.

package assert_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/evidence"
	"github.com/monumental-archive/stele/internal/report"
)

// otherDigest is bytes that are not the checksum manifest's — the
// disagreement itself.
const otherDigest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

// pinningManifest renders a manifest over the given entry JSON — the
// fixture's control over what the evidence manifest pins.
func pinningManifest(entries ...string) string {
	return `{"schema": ` + strconv.Itoa(evidence.Schema) + `, "classes": ["oci-image"], "storeVsa": true,` +
		` "machineryVersion": "9.9.9", "entries": [` + strings.Join(entries, ", ") + `]}`
}

// findingsFor narrows a sealed report's findings to one assertion.
func findingsFor(rep *report.Report, assertion string) []report.Finding {
	var out []report.Finding

	found := rep.Findings()
	for i := range found {
		if found[i].Assertion == assertion {
			out = append(out, found[i])
		}
	}

	return out
}

// TestChecksumAgreement is the cross-check's whole vocabulary: the
// disagreement is a finding, and everything that merely LOOKS like one
// is not.
func TestChecksumAgreement(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// arrange mutates the fixture release.
		arrange func(*fakeForge)
		// want are substrings the finding's detail must carry; empty
		// means the cross-check must find nothing.
		want []string
	}{
		{
			name:    "the healthy release's two documents agree",
			arrange: func(*fakeForge) {},
		},
		{
			name: "one name carrying two digests is the finding",
			arrange: func(f *fakeForge) {
				f.assetBytes["widget@v1.0.0"]["evidence-manifest.json"] = pinningManifest(
					manifestEntryPinned("widget-v1.0.0.tar.gz", "build-subject", "oci-image", "linux-amd64", otherDigest),
				)
			},
			want: []string{"widget-v1.0.0.tar.gz", subjectDigest, otherDigest},
		},
		{
			name: "every disagreeing name is named, in one finding",
			arrange: func(f *fakeForge) {
				f.assetBytes["widget@v1.0.0"]["evidence-manifest.json"] = pinningManifest(
					manifestEntryPinned("widget-v1.0.0.tar.gz", "build-subject", "oci-image", "linux-amd64", otherDigest),
					manifestEntryPinned("app.spdx.json", "evidence", "", "", otherDigest),
				)
			},
			want: []string{"widget-v1.0.0.tar.gz", "app.spdx.json", strings.Repeat("d", 64)},
		},
		{
			// The evidence manifest cannot pin itself, and the checksum
			// manifest does pin it. Judging that as a disagreement would
			// red every healthy release for the documents' own shapes.
			name: "a name only the checksum manifest carries is not judged",
			arrange: func(f *fakeForge) {
				f.assetBytes["widget@v1.0.0"]["checksums.txt"] += otherDigest + "  unlisted-v1.0.0.tar.gz\n"
			},
		},
		{
			name: "a name only the evidence manifest carries is not judged",
			arrange: func(f *fakeForge) {
				f.assetBytes["widget@v1.0.0"]["evidence-manifest.json"] = pinningManifest(
					manifestEntryPinned("widget-v1.0.0.tar.gz", "build-subject", "oci-image", "linux-amd64",
						subjectDigest),
					manifestEntryPinned("unshipped.json", "evidence", "", "", otherDigest),
				)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := deepForge()
			tt.arrange(f)

			rep := runDeepDemand(t, f, &fakeDeep{}, enrichedDeepPolicy(t)).rep

			got := findingsFor(rep, "manifest:checksums")

			if len(tt.want) == 0 {
				if len(got) != 0 {
					t.Fatalf("manifest:checksums findings = %+v, want none", got)
				}

				return
			}

			if len(got) != 1 {
				t.Fatalf("manifest:checksums findings = %+v, want exactly one", got)
			}

			for _, w := range tt.want {
				if !strings.Contains(got[0].Detail, w) {
					t.Fatalf("finding = %q, want it to carry %q", got[0].Detail, w)
				}
			}
		})
	}
}

// TestChecksumAgreementJudged proves the check is RECORDED on a
// release that can meet it: an excuse written against a check this run
// watched run clean is stale, which is the only observable difference
// between a check that held and a check nobody performed.
func TestChecksumAgreementJudged(t *testing.T) {
	t.Parallel()

	rep := runDeepDemand(t, deepForge(), &fakeDeep{}, enrichedDeepPolicy(t),
		report.Declared("widget@v1.0.0", "manifest:checksums", "debt.txt:1")).rep

	if doc := encoded(t, rep); !strings.Contains(doc, "staleExceptions") {
		t.Fatalf("the cross-check was not recorded on a release that pins its assets:\n%s", doc)
	}
}

// TestChecksumAgreementUnreadable: an unreadable checksum manifest is
// ONE cause, and `deep` has already spoken for it. A second red here
// would report one broken release as two defects.
func TestChecksumAgreementUnreadable(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name    string
		arrange func(assets map[string]string)
		want    string
	}{
		{
			name:    "no manifest to read",
			arrange: func(assets map[string]string) { delete(assets, "checksums.txt") },
			want:    "the checksum manifest is unreadable: no such asset",
		},
		{
			// A damaged line is not one nobody wrote: skipped, the file
			// it pinned would go unjudged in silence.
			name: "a manifest holding one line that is no record",
			arrange: func(assets map[string]string) {
				assets["checksums.txt"] = "\n" + otherDigest + "  other\n" + strings.ToUpper(otherDigest) + "  damaged\n"
			},
			want: "checksums.txt is not a checksum file: line 2 is not a sha256sum record",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := deepForge()
			tt.arrange(f.assetBytes["widget@v1.0.0"])

			rep := runDeepDemand(t, f, &fakeDeep{}, enrichedDeepPolicy(t)).rep

			if got := findingsFor(rep, "manifest:checksums"); len(got) != 0 {
				t.Fatalf("manifest:checksums findings = %+v, want none where the document would not read", got)
			}

			if got := findingsFor(rep, "deep"); len(got) != 1 || got[0].Detail != tt.want {
				t.Fatalf("deep findings = %+v, want the one cause reported once: %q", got, tt.want)
			}
		})
	}
}
