package levelcmd

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/osv"
	"github.com/monumental-archive/stele/internal/pkgtime"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// levelSays is one level run and what differs in it from run to run.
type levelSays struct {
	e     *levelEnv
	args  []string
	swaps []string
}

// holdLevelSays runs each row and holds what it says, whole, to the
// golden of its name.
func holdLevelSays(t *testing.T, rows map[string]levelSays) {
	t.Helper()

	for name, tt := range rows {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := clitest.RanIn(t.Context(), tt.e.Env, tt.e.over, append([]string{"level"}, tt.args...))
			clitest.Said(t, got, filepath.Join("testdata", "level-said", name+".golden"), tt.swaps...)
		})
	}
}

// fetches scripts the repository every remote serves. How long a fetch
// took is gitfetch's to say, and no two runs of it agree.
func (e *levelEnv) fetches(t *testing.T, name string, r *gittest.Repo) {
	t.Helper()

	remotes := clitest.GitRemotes(t, map[string]*gittest.Repo{name: r})
	e.NewGitSession = func(want gitfetch.Want, _ func(string, ...any)) *gitfetch.Session {
		return remotes(want, func(string, ...any) {})
	}
}

// ledgerSigner is the identity clitest.Policy declares for the links of
// acme/widget.
const ledgerSigner = "https://github.com/acme/widget/.github/workflows/source-attest.yml@refs/heads/main"

// signedMeasurer proves every half of every link, all signed by one
// identity.
type signedMeasurer struct{ scriptedVerifier }

func (signedMeasurer) MeasureBlob([]byte, string) (*trust.Verified, error) {
	return &trust.Verified{SAN: ledgerSigner}, nil
}

// proves scripts the boundary the run measures through.
func (e *levelEnv) proves(bv verify.BundleVerifier) *levelEnv {
	e.NewBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return bv, nil }

	return e
}

// TestLevelSourceSays: what a run says of the history it read, of the
// chain over it, and of what the forge adds, and of each it could not
// read.
func TestLevelSourceSays(t *testing.T) {
	t.Parallel()

	widget := clitest.NewSourceRepo(t)
	founded := widget.Commit("feat: the first")
	widget.Link(clitest.Policy, founded)
	tip := widget.Commit("fix: the second")

	// reviewed records the control the forge's rules corroborate, so its
	// review history is not read; unlinked has no ledger.
	reviewed, unlinked := clitest.NewSourceRepo(t), gittest.New(t)
	reviewedAt := reviewed.Commit("feat: the first")
	reviewed.Link(clitest.Policy, reviewedAt, "ORG_SOURCE_TWO_PARTY_REVIEW")
	unlinked.Commit("feat: the first")

	over := func(r *gittest.Repo, f gh.Forge) *levelEnv {
		e := levelWorld(t, f, nil)
		e.fetches(t, "acme/widget", r)

		return e
	}
	world := func(f gh.Forge) *levelEnv { return over(widget.Repo, f) }
	source := func(extra ...string) []string { return append([]string{"source", "--repo", "acme/widget"}, extra...) }
	swaps := []string{founded, "FOUNDED", founded[:12], "FOUNDED", tip[:12], "TIP"}

	// What git says of a branch that is not there is git's to word.
	const absent = "refs/heads/trunk"

	hist, err := gitrepo.Open(t.Context(), widget.Dir)
	if err != nil {
		t.Fatal(err)
	}

	_, unlisted := hist.Revisions(t.Context(), absent, time.Time{})
	_, unwalked := hist.Snapshot(t.Context(), absent, defaultNotesRef)
	unread := []string{unlisted.Error(), "REVISIONS REFUSED", unwalked.Error(), "SNAPSHOT REFUSED"}

	governed := &approvalsForge{parties: map[string]int{founded: 2}, missing: map[string]bool{tip: true}}
	governed.rules = []byte(`[{"type": "non_fast_forward"},
		{"type": "pull_request", "parameters": {"required_approving_review_count": 1}}]`)

	refusing := &approvalsForge{partyErr: errors.New("HTTP 500")}
	refusing.rulesErr = errors.New("HTTP 403")

	untrusted := world(&levelForge{})
	untrusted.withoutTrust()

	shield := filepath.Join(t.TempDir(), "shield.json")

	holdLevelSays(t, map[string]levelSays{
		"source": {
			e: world(governed).proves(signedMeasurer{}), args: source("--shield", shield), swaps: swaps,
		},
		"source-settled": {
			e: over(reviewed.Repo, governed).proves(signedMeasurer{}), args: source(),
			swaps: []string{reviewedAt[:12], "FOUNDED"},
		},
		"source-no-chain":   {e: over(unlinked, &levelForge{}), args: source()},
		"source-unproven":   {e: world(refusing), args: source(), swaps: swaps},
		"source-ungoverned": {e: world(&levelForge{}), args: source(), swaps: swaps},
		"source-no-trust":   {e: untrusted, args: source()},
		"source-bare-ref":   {e: world(&levelForge{}), args: source("--ref", "main")},
		"source-no-branch": {
			e: world(&levelForge{}), args: source("--ref", absent), swaps: unread,
		},
		"source-no-subject":  {e: world(&levelForge{}), args: []string{"source"}},
		"source-two-subject": {e: world(&levelForge{}), args: source("--org", "acme")},
	})
}

// TestLevelLeavesNoFetchBehind: the repositories a track, or a board,
// fetched are gone when it ends.
func TestLevelLeavesNoFetchBehind(t *testing.T) {
	r := gittest.New(t)
	r.Commit("feat: the first")

	e := levelWorld(t, &levelForge{}, nil)
	e.fetches(t, "acme/widget", r)

	dir := t.TempDir()

	for name, args := range map[string][]string{
		"a track": {"level", "source", "--repo", "acme/widget"},
		"a board": {"level", "--repo", "acme/widget", "--out-dir", dir},
	} {
		t.Run(name, func(t *testing.T) {
			clitest.LeavesNothing(t, func() { clitest.RanIn(t.Context(), e.Env, e.over, args) })
		})
	}
}

// TestLevelOverReleasesNeedsNoGit: only the source track reads history,
// so a run with no source to judge is judged on a machine without git.
func TestLevelOverReleasesNeedsNoGit(t *testing.T) {
	policy := boardPolicy(t, `"population": {"repositories": [
	  {"repo": "widget", "tracks": ["build"], "reason": "one cell"}
	]},`)
	dir := t.TempDir()

	t.Setenv("PATH", t.TempDir())

	for name, args := range map[string][]string{
		"build-no-release": {"level", "build", "--repo", "acme/widget"},
		"board":            {"level", "--repo", "acme/widget", "--policy", policy, "--out-dir", dir},
	} {
		t.Run(name, func(t *testing.T) {
			e := levelWorld(t, &levelForge{}, nil)

			clitest.Said(t, clitest.RanIn(t.Context(), e.Env, e.over, args),
				filepath.Join("testdata", "level-said", name+".golden"))
		})
	}
}

// unlistedAssets is a release whose assets the forge will not list.
type unlistedAssets struct{ levelForge }

func (*unlistedAssets) ReleaseAssets(context.Context, string, string, string) ([]string, error) {
	return nil, errors.New("HTTP 502")
}

// signedRelease is a release whose signing workflow the forge serves.
type signedRelease struct{ *unreadForge }

//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (*signedRelease) FileAt(context.Context, string, string, string, string) ([]byte, bool, error) {
	return []byte("jobs:\n  sign:\n    steps:\n      - run: sign\n"), true, nil
}

// failingScanner reads no inventory.
type failingScanner struct{}

func (failingScanner) Scan(context.Context, []byte) (*osv.Report, error) {
	return nil, errors.New("scanner torn")
}

// TestLevelReleaseSays: what a run says of a release's artifacts, and of
// each read that kept it from judging them.
func TestLevelReleaseSays(t *testing.T) {
	t.Parallel()

	const purl = "pkg:golang/example.com/dep@v1.0.0"

	proven := map[string]*trust.Verified{
		"release provenance": {SAN: dbSAN, Payload: []byte(provenanceFor(t, "sha256:"+linuxDigest))},
		"a verdict":          {SAN: dbSAN, Payload: []byte(`{"predicateType":"https://slsa.dev/verification_summary/v1"}`)},
		"signed provenance": {
			SAN: dbSAN, Payload: []byte(provenanceFor(t, "sha256:"+linuxDigest)),
			Extensions: certificate.Extensions{
				BuildSignerURI:    "https://github.com/acme/signer/.github/workflows/sign.yml@refs/heads/main",
				BuildSignerDigest: strings.Repeat("b", 40),
				RunnerEnvironment: "github-hosted",
			},
		},
	}
	inventory := []byte(`{"spdxVersion":"SPDX-2.3","packages":[{"externalRefs":[` +
		`{"referenceLocator":"` + purl + `"},{"referenceLocator":"pkg:golang/example.com/unknown@v1.0.0"}]}]}`)

	// release is unreadRelease with the inventory beside the artifacts,
	// pinned by the same digest manifest.
	release := func() *unreadForge {
		f := unreadRelease(t, false)
		f.released = time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
		f.assets = append(f.assets, "widget.spdx.json")
		f.files["widget.spdx.json"] = inventory
		f.files["checksums.txt"] = append(f.files["checksums.txt"], []byte(bare(indexDigest)+"  widget.spdx.json\n")...)
		f.bundles = map[string][]jsonx.Raw{linuxDigest: {jsonx.Raw("release provenance")}}

		return f
	}
	world := func(f gh.Forge) *levelEnv {
		return levelWorld(t, f, map[string]time.Time{purl: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}).
			proves(scriptedMeasurer{proven: proven})
	}

	throttled, unread := release(), release()
	throttled.attErrs = map[string]error{darwinDigest: errors.New("HTTP 403")}
	unread.assetErrs = map[string]error{
		"widget.spdx.json": errors.New("HTTP 403"), "widget_linux": errors.New("HTTP 403"),
	}

	unlisted := &unlistedAssets{}
	unlisted.tags = []string{"v1.0.0"}

	crowded := &levelForge{tags: []string{"v1.0.0"}}
	for i := range maxManifestProbes + 1 {
		crowded.assets = append(crowded.assets, fmt.Sprintf("part-%02d.bin", i))
	}

	// One artifact's provenance lies behind two bundles that are not it:
	// one that does not verify, and one that proves something else. The
	// other's asset cannot be read, and proven provenance is not asked for
	// the asset.
	signed := release()
	signed.bundles = map[string][]jsonx.Raw{
		linuxDigest:  {jsonx.Raw("forged"), jsonx.Raw("a verdict"), jsonx.Raw("signed provenance")},
		darwinDigest: {jsonx.Raw("signed provenance")},
	}
	signed.assetErrs = map[string]error{"widget_darwin": errors.New("HTTP 403")}

	torn := release()
	torn.assetErrs = map[string]error{"widget_darwin": errors.New("HTTP 403"), "widget.spdx.json": errors.New("HTTP 403")}

	// The packages of one inventory, in the order they are asked about:
	// the release's own, one whose registry fails, one no registry serves
	// and one that is dated.
	ingested := release()
	ingested.files["widget.spdx.json"] = []byte(`{"spdxVersion":"SPDX-2.3","packages":[{"externalRefs":[` +
		`{"referenceLocator":"pkg:golang/a/acme/widget@v1"},{"referenceLocator":"pkg:golang/b@v1"},` +
		`{"referenceLocator":"pkg:golang/c@v1"},{"referenceLocator":"pkg:golang/d@v1"}]}]}`)
	dated := world(ingested)
	dated.newPkgTime = func() pkgtime.Resolver {
		return scriptedPkgTime{
			when: map[string]time.Time{"pkg:golang/d@v1": time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)},
			torn: map[string]bool{"pkg:golang/b@v1": true},
		}
	}

	unnamed := release()
	unnamed.files["widget.spdx.json"] = []byte(`{"spdxVersion":"SPDX-2.3","packages":[]}`)

	untrusted, unscanned := world(release()), world(release())
	untrusted.withoutTrust()
	unscanned.NewScanner = func() osv.Scanner { return failingScanner{} }

	build, dependency := []string{"build", "--repo", "acme/widget"}, []string{"dependency", "--repo", "acme/widget"}

	holdLevelSays(t, map[string]levelSays{
		"build": {e: world(release()), args: build},
		"build-signed": {
			e: world(&signedRelease{unreadForge: signed}), args: append(slices.Clone(build), "--json"),
		},
		"build-asset-unread":       {e: world(torn), args: append(slices.Clone(build), "--json")},
		"build-store-unread":       {e: world(throttled), args: build},
		"build-no-trust":           {e: untrusted, args: build},
		"build-assets-unlisted":    {e: world(unlisted), args: build},
		"build-crowded":            {e: world(crowded), args: build},
		"dependency":               {e: world(release()), args: dependency},
		"dependency-ingestion":     {e: dated, args: dependency},
		"dependency-no-package":    {e: world(unnamed), args: dependency},
		"dependency-uninventoried": {e: world(unreadRelease(t, false)), args: dependency},
		"dependency-unread":        {e: world(unread), args: append(slices.Clone(dependency), "--json")},
		"dependency-unscanned":     {e: unscanned, args: dependency},
	})
}

// askedForge serves no release, and says whose it was asked for.
type askedForge struct{ levelForge }

func (*askedForge) ReleaseTags(_ context.Context, owner, repo string) ([]string, error) {
	return nil, fmt.Errorf("no releases of %s/%s", owner, repo)
}

// TestLevelOrgSays: how many of an organisation were measured, each
// repository asked for by its own name, a listing that would not say who
// they are, and the members a declaration leaves out of a track or out of
// sight.
func TestLevelOrgSays(t *testing.T) {
	t.Parallel()

	args := []string{"build", "--org", "acme"}
	asked := &askedForge{levelForge{repos: []string{"widget"}}}
	bearsNone := boardPolicy(t, `"population": {"repositories": [
	  {"repo": "widget", "tracks": ["dependency"], "reason": "publishes no build of its own"}
	]},`)
	partly := boardPolicy(t, `"population": {
	  "coverage": {"visibility": ["public"]},
	  "repositories": [
	    {"repo": "widget", "tracks": ["build"], "reason": "one cell"},
	    {"repo": "vault", "visibility": "private", "tracks": ["build"], "reason": "one cell"}
	  ]
	},`)

	holdLevelSays(t, map[string]levelSays{
		"org":          {e: levelWorld(t, &levelForge{repos: []string{"widget", "gadget"}}, nil), args: args},
		"org-unlisted": {e: levelWorld(t, &levelForge{listErr: errors.New("HTTP 502")}, nil), args: args},
		"org-unread":   {e: levelWorld(t, asked, nil), args: args},
		"org-bears-none": {
			e:    levelWorld(t, &levelForge{repos: []string{"widget"}}, nil),
			args: append(slices.Clone(args), "--policy", bearsNone),
		},
		"board-org": {
			e: levelWorld(t, asked, nil), args: []string{"--org", "acme", "--policy", partly, "--out-dir", t.TempDir()},
		},
	})
}

// TestLevelStreamSays: what a run says of a rolling digest, on the two
// tracks that read one, and of each read that kept it from judging it.
func TestLevelStreamSays(t *testing.T) {
	t.Parallel()

	policy := clitest.WritePolicy(t, strangerStreamPolicy)
	invBundle, invVerified := signedBy("inventory", spdxStatement)
	vexBundle, vexVerified := signedBy("decision", vexStatement)
	brokenBundle, brokenVerified := signedBy("broken", brokenVEXStatement)
	provBundle, provVerified := signedBy("provenance", provenanceFor(t, indexDigest))
	tornBundle, tornVerified := signedBy("no statement", "{{{")

	whole := clitest.ScriptedOCI{Resolved: indexDigest, IndexJSON: twoArchIndex}
	world := func(reader clitest.ScriptedOCI, index ...jsonx.Raw) (*levelEnv, *storeForgeStream) {
		f := &storeForgeStream{bundles: map[string][]jsonx.Raw{
			bare(indexDigest): index, bare(amdDigest): {invBundle}, bare(armDigest): {invBundle},
		}}
		f.repos = []string{"loom"}

		return streamEnv(t, f, reader, map[string]*trust.Verified{
			"inventory": invVerified, "decision": vexVerified, "broken": brokenVerified, "provenance": provVerified,
			"no statement": tornVerified,
		}), f
	}

	decided, _ := world(whole, vexBundle)
	undecided, _ := world(whole, brokenBundle)
	proven, _ := world(whole, provBundle)
	unresolved, _ := world(clitest.ScriptedOCI{ResolveErr: errors.New("registry unreachable")})
	unread, _ := world(clitest.ScriptedOCI{Resolved: indexDigest, IndexErr: errors.New("manifest unreachable")})
	untrusted, _ := world(whole)
	untrusted.withoutTrust()

	throttled, store := world(whole)
	store.attErr = errors.New("store unreachable")

	// Neither bundle over the index says anything of a dependency.
	beside, _ := world(whole, provBundle, tornBundle)

	single, _ := world(clitest.ScriptedOCI{Resolved: indexDigest, IndexJSON: `{}`}, provBundle)
	unproven, _ := world(clitest.ScriptedOCI{Resolved: indexDigest, IndexJSON: `{}`})
	unnamed, _ := world(clitest.ScriptedOCI{
		Resolved: indexDigest, IndexJSON: `{"manifests":[{},{"digest":""},{"digest":"` + amdDigest + `"}]}`,
	})

	partial := &unreadForge{attErrs: map[string]error{bare(armDigest): errors.New("store unreachable")}}
	partial.repos = []string{"loom"}
	partly := streamEnv(t, partial, whole, nil)

	over := func(track string) []string { return []string{track, "--org", "atelier", "--policy", policy} }

	holdLevelSays(t, map[string]levelSays{
		"stream-dependency":              {e: decided, args: over("dependency")},
		"stream-dependency-beside":       {e: beside, args: over("dependency")},
		"stream-dependency-unnamed":      {e: unnamed, args: over("dependency")},
		"stream-build-single":            {e: single, args: over("build")},
		"stream-build-single-unproven":   {e: unproven, args: over("build")},
		"stream-build-partly":            {e: partly, args: over("build")},
		"stream-dependency-broken":       {e: undecided, args: over("dependency")},
		"stream-dependency-unresolved":   {e: unresolved, args: over("dependency")},
		"stream-dependency-unread":       {e: unread, args: over("dependency")},
		"stream-dependency-no-trust":     {e: untrusted, args: over("dependency")},
		"stream-dependency-store-unread": {e: throttled, args: over("dependency")},
		"stream-build":                   {e: proven, args: over("build")},
		"stream-build-platforms":         {e: decided, args: over("build")},
		"stream-build-no-trust":          {e: untrusted, args: over("build")},
		"stream-build-store-unread":      {e: throttled, args: over("build")},
	})
}
