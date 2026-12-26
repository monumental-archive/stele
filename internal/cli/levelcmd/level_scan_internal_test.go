// What `stele level dependency` makes of its scans (stele#629): the
// scanner is a stand-in started as the real one is, so what it prints is
// read the way the real one's report is.

package levelcmd

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/level"
	"github.com/monumental-archive/stele/internal/osv"
	"github.com/monumental-archive/stele/internal/population"
	"github.com/monumental-archive/stele/internal/standin"
	"github.com/monumental-archive/stele/internal/trust"
)

// What osv-scanner prints for an inventory it finds nothing in, beside the
// config block it always emits, and for one that holds the stream's own
// package, so a decision over it can be joined.
const (
	cleanReport = `{"results":[],"experimental_config":{"licenses":{"summary":false,"allowlist":null}}}`
	loomReport  = `{"results":[{"packages":[{"package":{"name":"loom-core","version":"0.1.0","ecosystem":"cargo"},` +
		`"vulnerabilities":[{"id":"GHSA-loom"}]}]}]}`
)

// prints makes the scanner of each surface, in the order they are
// gathered, print the report given for it.
func (e *levelEnv) prints(t *testing.T, reports ...string) {
	t.Helper()

	scanners := make([]osv.Scanner, 0, len(reports))
	for _, report := range reports {
		dir := standin.Plant(t, "osv-scanner", &standin.Spec{Stdout: report})
		scanners = append(scanners, osv.Runner{Bin: filepath.Join(dir, "osv-scanner")})
	}

	e.NewScanner = func() osv.Scanner {
		next := scanners[0]
		scanners = scanners[1:]

		return next
	}
}

// releaseWithInventory is a release of one artifact and an inventory
// that covers it.
func releaseWithInventory() levelForge {
	return levelForge{
		tags: []string{"v1.0.0"}, assets: []string{"checksums.txt", "widget.spdx.json"},
		files: map[string][]byte{
			"checksums.txt": []byte(linuxDigest + "  widget\n"),
			"widget.spdx.json": []byte(`{"spdxVersion":"SPDX-2.3","packages":[{"externalRefs":[` +
				`{"referenceLocator":"pkg:cargo/loom-core@0.1.0"}]}]}`),
		},
	}
}

// twoScans is what a run made of two surfaces: the sealed facts, and the
// lines it said of the findings.
type twoScans struct {
	facts map[string]string
	said  string
}

// scannedSurfaces gathers the dependency track of a repository that
// publishes a release and a stream, their scanners printing the two
// reports.
func scannedSurfaces(t *testing.T, release, stream string) twoScans {
	t.Helper()

	invBundle, invVerified := signedBy("inventory", spdxStatement)
	forge := &storeForgeStream{
		levelForge: releaseWithInventory(),
		bundles:    map[string][]jsonx.Raw{bare(amdDigest): {invBundle}, bare(armDigest): {invBundle}},
	}

	e := streamEnv(t, forge, clitest.ScriptedOCI{Resolved: indexDigest, IndexJSON: twoArchIndex},
		map[string]*trust.Verified{"inventory": invVerified})
	e.prints(t, release, stream)

	kind := population.SurfaceRelease
	ev := &level.Evidence{Owner: "atelier", Repo: "loom"}
	la := &levelArgs{
		track: level.TrackDependency, owner: "atelier", name: "loom",
		surfaces: []population.Surface{{Kind: &kind}, streamSurface()},
	}

	var log strings.Builder

	la.gatherDependency(t.Context(), e, ev, forge, command.NewLatch(&log))

	var said strings.Builder

	for line := range strings.Lines(log.String()) {
		if strings.Contains(line, "advisory finding(s)") {
			said.WriteString(line)
		}
	}

	return twoScans{facts: sealedFacts(t, level.Assess(level.TrackDependency, ev)), said: said.String()}
}

// TestLevelDependencyUnreadReportIsUnevaluated: a report nobody could
// read is not a scan that found nothing.
func TestLevelDependencyUnreadReportIsUnevaluated(t *testing.T) {
	t.Parallel()

	for _, printed := range []string{"not json", "", "{}"} {
		release := releaseWithInventory()

		e := levelWorld(t, &release, nil)
		e.prints(t, printed)

		ev := (&levelArgs{track: level.TrackDependency, owner: "acme", name: "widget"}).
			gather(t.Context(), e, &release, command.NewLatch(&strings.Builder{}))
		assessed := level.Assess(level.TrackDependency, ev)
		facts := sealedFacts(t, assessed)

		for _, requirement := range []string{"dependency/scanned", "dependency/triaged"} {
			if got := facts[requirement]; !strings.HasPrefix(got, "UNDETERMINED: ") ||
				!strings.Contains(got, "release v1.0.0: inventory widget.spdx.json could not be scanned: osv: ") {
				t.Errorf("a scanner that printed %q: %s = %q, want it unevaluated, naming the inventory",
					printed, requirement, got)
			}
		}

		// The inventory is there whatever the scan came to, and it is
		// the whole of level one.
		if got := assessed.Level(); got != "SLSA_DEPENDENCY_LEVEL_1" {
			t.Errorf("a scanner that printed %q: level = %s, want no level the scan would have to hold", printed, got)
		}
	}
}

// TestLevelDependencyPartialScanIsUnevaluated: one surface scanned clean
// does not answer for another whose scan failed.
func TestLevelDependencyPartialScanIsUnevaluated(t *testing.T) {
	t.Parallel()

	facts := scannedSurfaces(t, cleanReport, "not json").facts

	for _, requirement := range []string{"dependency/scanned", "dependency/triaged"} {
		if got := facts[requirement]; !strings.HasPrefix(got, "UNDETERMINED: ") ||
			!strings.Contains(got, "loom:rolling: inventory "+amdDigest+" could not be scanned: ") {
			t.Errorf("%s = %q, want it unevaluated, naming the stream's inventory", requirement, got)
		}
	}
}

// TestLevelDependencyCountsEachSurface: a surface's line states its own
// findings, and the sealed facts the total.
func TestLevelDependencyCountsEachSurface(t *testing.T) {
	t.Parallel()

	got := scannedSurfaces(t, loomReport, cleanReport)

	want := "level: release v1.0.0: 1 advisory finding(s), 0 carrying a published decision\n" +
		"level: " + streamRegistry + ":" + streamTag + ": 0 advisory finding(s), 0 carrying a published decision\n"
	if got.said != want {
		t.Errorf("the run said\n%s\nwant\n%s", got.said, want)
	}

	const total = "REFUTED: 1 of 1 advisory finding(s) carry no published triage decision"
	if triaged := got.facts["dependency/triaged"]; !strings.HasPrefix(triaged, total) {
		t.Errorf("dependency/triaged = %q, want it to begin %q", triaged, total)
	}
}
