// What a release is judged on is every asset it published (stele#764).
//
// A release's listing is the whole of what that publish emitted, so a
// question about it has an answer however many assets there are: an
// inventory that is not among them was not published, and an artifact
// is measured whether or not a checksum file names it.

package levelcmd

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/trust"
)

// releaseSaid is what one run over one release said: its report, and
// what it wrote beside it.
type releaseSaid struct{ report, log string }

// measuresRelease runs one track over the release a forge serves.
func measuresRelease(t *testing.T, e *levelEnv, track string) releaseSaid {
	t.Helper()

	got := clitest.RanIn(t.Context(), e.Env, e.over, []string{"level", track, "--repo", "acme/widget", "--json"})

	return releaseSaid{report: got.Stdout, log: got.Stderr}
}

// holds fails the test for each text the run did not say.
func (r releaseSaid) holds(t *testing.T, report string, logs ...string) {
	t.Helper()

	if !strings.Contains(r.report, report) {
		t.Errorf("the report does not carry %q:\n%s", report, r.report)
	}

	for _, line := range logs {
		if !strings.Contains(r.log, line+"\n") {
			t.Errorf("the run did not say %q:\n%s", line, r.log)
		}
	}
}

// TestLevelDependencyRefutesAReleaseWithNoInventory: twenty-two assets
// and none an inventory is a release that published no inventory.
func TestLevelDependencyRefutesAReleaseWithNoInventory(t *testing.T) {
	t.Parallel()

	f := &levelForge{tags: []string{"v1.0.0"}, files: map[string][]byte{}}

	for i := range 22 {
		name := fmt.Sprintf("widget-%02d.tar.gz", i)
		f.assets = append(f.assets, name)
		f.files[name] = []byte("\x1f\x8b\x08 " + name)
	}

	measuresRelease(t, levelWorld(t, f, nil), "dependency").holds(t,
		`"dependency/inventory","value":"REFUTED: 22 of 22 published artifact(s) have no published inventory: `,
		"level: release v1.0.0: none of its assets is an inventory",
		"level: release v1.0.0: 0 inventoried, 22 not",
	)
}

// TestLevelBuildMeasuresAReleaseWithNoDigestManifest: the artifacts are
// what the forge lists, each under the digest it states, and the store
// is asked about each by it. One the forge states none for is asked
// about by the digest of its bytes.
func TestLevelBuildMeasuresAReleaseWithNoDigestManifest(t *testing.T) {
	t.Parallel()

	hashed := chain.SHA256Hex([]byte("\x7fELF hashed"))

	f := &storeForgeStream{bundles: map[string][]jsonx.Raw{
		linuxDigest: {jsonx.Raw("one")}, hashed: {jsonx.Raw("two")},
	}}
	f.tags = []string{"v1.0.0"}
	f.assets = []string{"widget_linux", "widget_hashed"}
	f.files = map[string][]byte{"widget_linux": []byte("\x7fELF"), "widget_hashed": []byte("\x7fELF hashed")}
	f.stated = map[string]string{"widget_linux": linuxDigest, "widget_hashed": ""}

	e := streamEnv(t, f, clitest.ScriptedOCI{}, map[string]*trust.Verified{
		"one": {SAN: dbSAN, Payload: []byte(provenanceFor(t, "sha256:"+linuxDigest))},
		"two": {SAN: dbSAN, Payload: []byte(provenanceFor(t, "sha256:"+hashed))},
	})

	measuresRelease(t, e, "build").holds(t,
		`"build/provenance-exists","value":"HELD: all 2 published artifact(s) carry provenance`,
		"level: release v1.0.0: 2 artifact(s) measured (2 file, 0 registry)",
	)
}

// TestLevelDoesNotCountAManifestInAnotherFormatAsAnArtifact: an evidence
// manifest this build does not read is still evidence about the release.
// What it says was published outside the assets is unknown, so the Build
// leg judges none of them; the Dependency leg asks each file it can see.
func TestLevelDoesNotCountAManifestInAnotherFormatAsAnArtifact(t *testing.T) {
	t.Parallel()

	const (
		manifest = "evidence-manifest.json"
		account  = "release v1.0.0: the evidence manifest evidence-manifest.json could not be read, so what the" +
			" release published outside its assets is unknown: evidence: jsonx: schema 4 is not the implemented schema 5"
	)

	published := iiifFixture(t, "evidence-manifest.json.published")
	f := &levelForge{
		tags: []string{"v1.0.0"}, assets: []string{manifest, "widget"},
		files: map[string][]byte{
			manifest: bytes.Replace(published, []byte(`"schema":5`), []byte(`"schema":4`), 1), "widget": []byte("\x7fELF"),
		},
	}

	build := measuresRelease(t, levelWorld(t, f, nil), "build")
	build.holds(t, `"build/provenance-exists","value":"UNDETERMINED: 1 of the 1 surface(s)`, "level: "+account+
		" — refusing, never best-efforting")

	if want := "— release: " + account; !strings.Contains(build.report, want) {
		t.Errorf("the surface's account does not carry %q:\n%s", want, build.report)
	}

	measuresRelease(t, levelWorld(t, f, nil), "dependency").holds(t,
		`"dependency/inventory","value":"REFUTED: 1 of 1 published artifact(s) have no published inventory: [widget]`)
}

// TestLevelCountsOnlyUnreadAssets: the line counts the assets that could
// not be read, and the account names each once with its own error.
func TestLevelCountsOnlyUnreadAssets(t *testing.T) {
	t.Parallel()

	f := unreadRelease(t, false)
	f.assetErrs = map[string]error{"widget_darwin": errors.New("HTTP 403")}

	const account = "release v1.0.0: asset widget_darwin could not be read, so whether it is an artifact or" +
		" evidence about the release is unknown: HTTP 403"

	got := measuresRelease(t, levelWorld(t, f, nil), "dependency")
	got.holds(t, `"dependency/inventory","value":"UNDETERMINED: 1 of the 1 surface(s)`,
		"level: release v1.0.0: 1 asset(s) could not be read, so no artifact is judged")

	if want := "— release: " + account + `"`; !strings.Contains(got.report, want) {
		t.Errorf("the surface's account does not carry %q:\n%s", want, got.report)
	}
}

// TestLevelDoesNotRefuteTriageOnAFailedRead: a finding is undecided only
// where every decision the release published was read. The asset that
// could not be is the decision.
func TestLevelDoesNotRefuteTriageOnAFailedRead(t *testing.T) {
	t.Parallel()

	const decisions = "widget.openvex.json"

	f := &unreadForge{assetErrs: map[string]error{decisions: errors.New("HTTP 502")}}
	f.levelForge = releaseWithInventory()
	f.assets = append(f.assets, decisions)

	got := measuresRelease(t, levelWorld(t, f, nil), "dependency")
	got.holds(t, `"dependency/triaged","value":"UNDETERMINED: `,
		"level: release v1.0.0: 1 asset(s) could not be read, so no artifact is judged")

	if want := "release v1.0.0: asset " + decisions + " could not be read"; !strings.Contains(got.report, want) {
		t.Errorf("the surface's account does not carry %q:\n%s", want, got.report)
	}
}

// TestLevelBuildReadsAnOrganisationsRelease: a release published with
// everything this tool's own evidence layout puts beside its artifacts
// has the artifacts it was built with and no others.
func TestLevelBuildReadsAnOrganisationsRelease(t *testing.T) {
	t.Parallel()

	verdict, err := os.ReadFile(filepath.Join("..", "..", "shipped", "testdata", "signed-statement-seed.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	f := &levelForge{tags: []string{"v0.2.4"}, files: iiifRelease(t)}
	f.assets = append(iiifAssets(f.files), "source-verdict.json")
	f.files["source-verdict.json"] = verdict

	// The recorded release ships an image alone; these are archives beside it.
	for _, target := range []string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64"} {
		name := target + ".tar.gz"
		f.assets = append(f.assets, name)
		f.files[name] = []byte("\x1f\x8b\x08 " + target)
	}

	got := measuresRelease(t, levelWorld(t, f, nil), "build")
	got.holds(t,
		`"build/provenance-exists","value":"REFUTED: 5 of 5 published artifact(s) carry no provenance identifying them: `+
			`[darwin-amd64.tar.gz darwin-arm64.tar.gz linux-amd64.tar.gz linux-arm64.tar.gz `+iiifImage+`]`,
		"level: source-verdict.json is an evidence document, not a build subject",
		"level: release v0.2.4: 5 artifact(s) measured (4 file, 1 registry)",
	)

	if strings.Contains(got.log, "names no registry subjects") {
		t.Errorf("a release whose manifest was read is said to name no registry subject:\n%s", got.log)
	}
}
