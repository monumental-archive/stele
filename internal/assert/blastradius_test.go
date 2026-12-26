// The blast-radius table: decided passes, undecided gates, the
// os/eco split with its fixable asymmetry, the canary, the stale
// decisions, and the loud faults (empty scan, unattested SBOM).

package assert_test

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/osv"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/vexjoin"
)

const blastPolicyJSON = `{
  "issuer": "https://token.example.com",
  "trust": {"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}},
  "evidence": {
    "sbomSuffix": ".spdx.json",
    "checksums": "checksums.txt",
    "umbrellaBundle": "attestations.intoto.jsonl",
    "manifestAsset": "evidence-manifest.json",
    "classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}
  },
  "blastRadius": {
    "osEcosystems": ["debian", "alpine"],
    "canary": {"repo": "widget", "tag": "v1.0.0", "advisory": "RUSTSEC-2021-0127"}
  }
}`

const sbomContent = `{"spdxVersion": "SPDX-2.3"}`

// scanResult renders one osv-scanner report with one finding. The
// advisory is always the canary so each row satisfies the canary and
// isolates its own axis.
//
//nolint:unparam // the fixed advisory is the point, see above
func scanResult(advisory, pkg, version, ecosystem string, fix bool) string {
	fixed := ""
	if fix {
		fixed = `{"fixed": "` + version + `-fixed"}`
	}

	return `{"results": [{"packages": [{
	  "package": {"name": "` + pkg + `", "version": "` + version + `", "ecosystem": "` + ecosystem + `"},
	  "vulnerabilities": [{"id": "` + advisory + `",
	    "affected": [{"ranges": [{"events": [` + fixed + `]}]}]}]}]}]}`
}

type fakeScanner struct {
	out string
	err error
}

func (f fakeScanner) Scan(context.Context, []byte) (*osv.Report, error) {
	if f.err != nil {
		return nil, f.err
	}

	return osv.ReadReport([]byte(f.out))
}

// blastForge scripts one release of widget carrying an attested SBOM.
func blastForge() *fakeForge {
	return &fakeForge{
		repos:  []string{"widget"},
		tags:   map[string][]string{"widget": {"v1.0.0"}},
		assets: map[string][]string{"widget@v1.0.0": {"app.spdx.json"}},
		assetBytes: map[string]map[string]string{
			"widget@v1.0.0": {"app.spdx.json": sbomContent},
		},
		store: map[string][]string{chain.SHA256Hex([]byte(sbomContent)): {`{"bundle": 1}`}},
	}
}

func decided(t *testing.T, advisory, pkg, version string) *vexjoin.Decisions {
	t.Helper()

	return decidedAs(t, "not_affected", advisory, pkg, version)
}

// decidedAs records one decision under an arbitrary status, so a row
// can vary the ONE thing that decides whether a decision is an exit.
func decidedAs(t *testing.T, status, advisory, pkg, version string) *vexjoin.Decisions {
	t.Helper()

	d := &vexjoin.Decisions{}
	doc := `{"timestamp": "2026-01-01T00:00:00Z",
	  "statements": [{"vulnerability": {"name": "` + advisory + `"}, "status": "` + status + `",
	  "products": [{"@id": "pkg:cargo/` + pkg + `@` + version + `"}]}]}`

	if err := vexjoin.Parse(d, []byte(doc), "test.openvex.json"); err != nil {
		t.Fatal(err)
	}

	return d
}

// loadBlastPolicy is the scan walk's policy, so rows that call the
// engine directly declare the same obligations runBlast does.
func loadBlastPolicy(t *testing.T) *assert.Policy {
	t.Helper()

	pol, err := loadPolicy(blastPolicyJSON)
	if err != nil {
		t.Fatal(err)
	}

	return pol
}

func runBlast(t *testing.T, f *fakeForge, scanner osv.Scanner, d *vexjoin.Decisions) *report.Report {
	t.Helper()

	pol := loadBlastPolicy(t)

	rep, err := assert.BlastRadius(t.Context(), pol, orgPop(t, f, nil), f, scanner, d,
		report.NewJournal(), func(string, ...any) {})
	if err != nil {
		t.Fatalf("BlastRadius: %v", err)
	}

	return rep
}

// The canary advisory doubles as the scripted finding in most rows,
// so the canary is satisfied and the row under test is isolated.
const canaryScan = `RUSTSEC-2021-0127`

func TestBlastRadiusVerdicts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		scan      string
		decisions *vexjoin.Decisions
		want      report.Verdict
	}{
		{
			"a decided finding passes",
			scanResult(canaryScan, "serde_cbor", "0.11.2", "crates.io", false),
			decided(t, canaryScan, "serde_cbor", "0.11.2"),
			report.VerdictPass,
		},
		{
			"an undecided ecosystem finding gates",
			scanResult(canaryScan, "serde_cbor", "0.11.2", "crates.io", false),
			&vexjoin.Decisions{},
			report.VerdictFail,
		},
		{
			"an affected decision admits the finding and does not excuse it",
			scanResult(canaryScan, "serde_cbor", "0.11.2", "crates.io", false),
			decidedAs(t, "affected", canaryScan, "serde_cbor", "0.11.2"),
			report.VerdictFail,
		},
		{
			"an under_investigation decision is an unfinished judgment, not an exit",
			scanResult(canaryScan, "serde_cbor", "0.11.2", "crates.io", false),
			decidedAs(t, "under_investigation", canaryScan, "serde_cbor", "0.11.2"),
			report.VerdictFail,
		},
		{
			"a false_positive decision is the same denial in another dialect",
			scanResult(canaryScan, "serde_cbor", "0.11.2", "crates.io", false),
			decidedAs(t, "false_positive", canaryScan, "serde_cbor", "0.11.2"),
			report.VerdictPass,
		},
		{
			"a decision for another version does not extend",
			scanResult(canaryScan, "serde_cbor", "0.11.3", "crates.io", false),
			decided(t, canaryScan, "serde_cbor", "0.11.2"),
			report.VerdictFail,
		},
		{
			"an unfixed OS package is the rebuild cadence's input, not red",
			scanResult(canaryScan, "libssl", "1.1.1", "Debian:12", false),
			&vexjoin.Decisions{},
			report.VerdictPass,
		},
		{
			"an OS package WITH a shipped fix gates like everything else",
			scanResult(canaryScan, "libssl", "1.1.1", "Debian:12", true),
			&vexjoin.Decisions{},
			report.VerdictFail,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rep := runBlast(t, blastForge(), fakeScanner{out: tt.scan}, tt.decisions)
			if rep.Verdict() != tt.want {
				t.Fatalf("verdict = %s, want %s\nfindings: %+v", rep.Verdict(), tt.want, rep.Findings())
			}
		})
	}
}

func TestBlastRadiusCanaryMissed(t *testing.T) {
	t.Parallel()

	// A scan that never yields the canary advisory cannot see —
	// CANNOT_JUDGE even though nothing gated.
	rep := runBlast(t, blastForge(),
		fakeScanner{out: `{"results": []}`}, &vexjoin.Decisions{})
	if rep.Verdict() != report.VerdictCannotJudge {
		t.Fatalf("verdict = %s, want CANNOT_JUDGE for the missed canary", rep.Verdict())
	}
}

func TestBlastRadiusLoudFaults(t *testing.T) {
	t.Parallel()

	t.Run("an unattested SBOM reddens before scanning", func(t *testing.T) {
		t.Parallel()

		f := blastForge()
		f.store = nil

		rep := runBlast(t, f, fakeScanner{out: `{"results": []}`}, &vexjoin.Decisions{})
		if rep.Verdict() == report.VerdictPass {
			t.Fatal("an SBOM the store does not vouch for passed")
		}

		found := false

		for _, fd := range rep.Findings() {
			if strings.Contains(fd.Assertion, "unattested") {
				found = true
			}
		}

		if !found {
			t.Fatalf("no unattested finding: %+v", rep.Findings())
		}
	})

	t.Run("a zero-package scan reddens rather than reporting clean", func(t *testing.T) {
		t.Parallel()

		rep := runBlast(t, blastForge(), fakeScanner{err: osv.ErrZeroPackages}, &vexjoin.Decisions{})
		if rep.Verdict() == report.VerdictPass {
			t.Fatal("a scan that read nothing reported clean")
		}
	})

	t.Run("zero SBOMs scanned cannot judge", func(t *testing.T) {
		t.Parallel()

		f := blastForge()
		f.assets = map[string][]string{"widget@v1.0.0": {"whatever.tar.gz"}}

		rep := runBlast(t, f, fakeScanner{out: `{"results": []}`}, &vexjoin.Decisions{})
		if rep.Verdict() != report.VerdictCannotJudge {
			t.Fatalf("verdict = %s, want CANNOT_JUDGE", rep.Verdict())
		}
	})
}

// TestBlastRadiusReportsDecisionsSeenNotExcusing pins the other half
// of the status rule (#222): a decision that is not an exit is still
// a judgment a human made, so it is STATED. A non-excusing decision
// dropped in silence would read exactly like one nobody ever wrote.
func TestBlastRadiusReportsDecisionsSeenNotExcusing(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		status string
		stated bool
	}{
		{"affected", true},
		{"under_investigation", true},
		{"fixed", true},
		{"not_affected", false},
		{"false_positive", false},
	} {
		t.Run(tt.status, func(t *testing.T) {
			t.Parallel()

			rep := runBlast(t, blastForge(),
				fakeScanner{out: scanResult(canaryScan, "serde_cbor", "0.11.2", "crates.io", false)},
				decidedAs(t, tt.status, canaryScan, "serde_cbor", "0.11.2"))

			var buf bytes.Buffer
			if err := rep.Encode(&buf); err != nil {
				t.Fatalf("Encode: %v", err)
			}

			got := strings.Contains(buf.String(), "decisionsSeenNotExcusing")
			if got != tt.stated {
				t.Fatalf("decisionsSeenNotExcusing present = %v for status %q, want %v\n%s",
					got, tt.status, tt.stated, buf.String())
			}

			if tt.stated && !strings.Contains(buf.String(), tt.status) {
				t.Fatalf("the fact does not name the status seen:\n%s", buf.String())
			}
		})
	}
}

// TestBlastRadiusStaleDecision pins the retirement rule: a decision
// matching no current finding is carried as a stale exception, and
// the verdict is untouched by it.
func TestBlastRadiusStaleDecision(t *testing.T) {
	t.Parallel()

	d := decided(t, "RUSTSEC-2000-0001", "gone_pkg", "0.0.1")
	extra := decided(t, canaryScan, "serde_cbor", "0.11.2")

	for _, dec := range extra.All() {
		doc := `{"timestamp": "2026-01-01T00:00:00Z",
	  "statements": [{"vulnerability": {"name": "` + dec.Key.Advisory() + `"}, "status": "not_affected",
		  "products": [{"@id": "pkg:cargo/` + dec.Key.Package() + `@` + dec.Key.Version() + `"}]}]}`
		if err := vexjoin.Parse(d, []byte(doc), dec.Origin); err != nil {
			t.Fatal(err)
		}
	}

	rep := runBlast(t, blastForge(),
		fakeScanner{out: scanResult(canaryScan, "serde_cbor", "0.11.2", "crates.io", false)}, d)
	if rep.Verdict() != report.VerdictPass {
		t.Fatalf("verdict = %s, want PASS with the stale decision listed", rep.Verdict())
	}
}

// TestBlastRadiusPolicyRefusals pins the section's own guards.
func TestBlastRadiusPolicyRefusals(t *testing.T) {
	t.Parallel()

	empty := strings.Replace(blastPolicyJSON, `"osEcosystems": ["debian", "alpine"]`, `"osEcosystems": []`, 1)
	if _, err := loadPolicy(empty); err == nil ||
		!strings.Contains(err.Error(), "osEcosystems") {
		t.Fatalf("error = %v, want the empty-ecosystems refusal", err)
	}

	partial := strings.Replace(blastPolicyJSON, `"repo": "widget", `, "", 1)
	if _, err := loadPolicy(partial); err == nil ||
		!strings.Contains(err.Error(), "canary") {
		t.Fatalf("error = %v, want the incomplete-canary refusal", err)
	}

	// A policy with no blastRadius section refuses the walk by name.
	noSection, err := loadPolicy(testPolicyJSON)
	if err != nil {
		t.Fatal(err)
	}

	_, err = assert.BlastRadius(
		t.Context(), noSection, orgPop(t, blastForge(), nil), blastForge(), fakeScanner{out: "{}"},
		&vexjoin.Decisions{}, report.NewJournal(), func(string, ...any) {},
	)
	if err == nil {
		t.Fatal("a policy with no blastRadius section did not refuse")
	}
}

// TestBlastRadiusBeforeTheStart (stele#677): a release before its
// repository's start is not scanned, so a finding only it carries is no
// finding, and the same corpus with no start declared reddens on it.
func TestBlastRadiusBeforeTheStart(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		starts assert.ReleaseStarts
		want   []string
	}{
		"a start after it":  {starts: assert.ReleaseStarts{"widget": "v1.0.0"}},
		"no start declared": {want: []string{"widget@v0.9.0"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := blastForge()
			f.tags["widget"] = []string{"v0.9.0", "v1.0.0"}
			f.assets["widget@v0.9.0"] = []string{"old.spdx.json"}
			f.assetBytes["widget@v0.9.0"] = map[string]string{"old.spdx.json": `{"spdxVersion": "SPDX-2.2"}`}

			pol := loadBlastPolicy(t)
			pol.ReleasesFrom = tt.starts

			rep, err := assert.BlastRadius(t.Context(), pol, orgPop(t, f, nil), f, canaryOnly,
				decided(t, canaryScan, "serde", "1.0.0"), report.NewJournal(), func(string, ...any) {})
			if err != nil {
				t.Fatalf("BlastRadius = %v", err)
			}

			var subjects []string
			for _, fd := range rep.Findings() {
				subjects = append(subjects, fd.Subject)
			}

			if !slices.Equal(subjects, tt.want) {
				t.Errorf("findings on %v, want %v", subjects, tt.want)
			}
		})
	}
}

// TestBlastRadiusOutsideThePattern (stele#677): a published release
// whose tag is no release tag is not scanned and is only counted, and
// the same corpus under a policy that declares no pattern reddens on it.
func TestBlastRadiusOutsideThePattern(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		policy    string
		want, log []string
	}{
		"outside it": {
			policy: selectingVersions(blastPolicyJSON),
			log:    []string{"assert: blast-radius: widget: 1 published release(s) outside tags.tagPattern, not judged"},
		},
		"no pattern declared": {policy: blastPolicyJSON, want: []string{"widget@pkg-v1.0.0"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := blastForge()
			f.tags["widget"] = []string{"pkg-v1.0.0", "v1.0.0"}
			f.assets["widget@pkg-v1.0.0"] = []string{"old.spdx.json"}
			f.assetBytes["widget@pkg-v1.0.0"] = map[string]string{"old.spdx.json": `{"spdxVersion": "SPDX-2.2"}`}

			var log logged

			rep, err := assert.BlastRadius(t.Context(), mustPolicy(t, tt.policy), orgPop(t, f, nil), f, canaryOnly,
				decided(t, canaryScan, "serde", "1.0.0"), report.NewJournal(), log.logf)
			if err != nil {
				t.Fatalf("BlastRadius = %v", err)
			}

			var subjects []string
			for _, fd := range rep.Findings() {
				subjects = append(subjects, fd.Subject)
			}

			if !slices.Equal(subjects, tt.want) {
				t.Errorf("findings on %v, want %v", subjects, tt.want)
			}

			if !slices.Equal(log.outside, tt.log) {
				t.Errorf("logged %q, want %q", log.outside, tt.log)
			}
		})
	}
}
