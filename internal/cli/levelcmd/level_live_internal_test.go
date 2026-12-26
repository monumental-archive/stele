// The corroboration and review-history gatherers, branch by branch —
// the guard-branch law applied to the reads that keep a repository
// from minting its own level.

package levelcmd

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/level"
	"github.com/monumental-archive/stele/internal/verify"
)

// rulesForge scripts the forge's effective-rules answer.
type rulesForge struct {
	levelForge

	rules    []byte
	rulesErr error
}

func (f *rulesForge) BranchRules(_ context.Context, _, _, _ string) ([]byte, error) {
	return f.rules, f.rulesErr
}

func (f *rulesForge) Rulesets(_ context.Context, _, _ string) ([]byte, error) {
	return nil, errors.New("unused")
}

func (f *rulesForge) Ruleset(_ context.Context, _, _ string, _ int64) ([]byte, error) {
	return nil, errors.New("unused")
}

// approvalsForge scripts the review-history answer on top of rules.
type approvalsForge struct {
	rulesForge

	parties  map[string]int
	missing  map[string]bool
	partyErr error
}

//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (f *approvalsForge) Approvals(_ context.Context, _, _, rev string) (int, bool, error) {
	if f.partyErr != nil {
		return 0, false, f.partyErr
	}

	if f.missing[rev] {
		return 0, false, nil
	}

	return f.parties[rev], true, nil
}

// TestLiveRulesDegradedReads: every way the corroboration read can
// fail leaves nil — which the judge turns into unevaluated control
// rungs — never a fabricated answer in either direction.
func TestLiveRulesDegradedReads(t *testing.T) {
	la := &levelArgs{track: level.TrackSource, owner: "acme", name: "widget", ref: "refs/heads/main"}

	t.Run("a forge that cannot serve rules", func(t *testing.T) {
		out := command.NewLatch(&strings.Builder{})
		if got := la.liveRules(t.Context(), &levelForge{}, out); got != nil {
			t.Errorf("liveRules = %+v, want nil from a forge with no rules surface", got)
		}
	})

	t.Run("an unreadable rules answer", func(t *testing.T) {
		out := command.NewLatch(&strings.Builder{})
		f := &rulesForge{rulesErr: errors.New("HTTP 403")}

		if got := la.liveRules(t.Context(), f, out); got != nil {
			t.Errorf("liveRules = %+v, want nil from an unreadable read", got)
		}
	})

	t.Run("a readable answer becomes the domain's facts", func(t *testing.T) {
		out := command.NewLatch(&strings.Builder{})
		f := &rulesForge{rules: []byte(`[{"type": "non_fast_forward"},
			{"type": "pull_request", "parameters": {"required_approving_review_count": 1}}]`)}

		got := la.liveRules(t.Context(), f, out)
		if got == nil || !got.Restrictive || !got.ForcePushBlocked || got.RequiredApprovals != 1 {
			t.Errorf("liveRules = %+v, want the forge's facts", got)
		}
	})
}

// TestGatherApprovalsBranches: the review-history walk's guards — the
// missing surface, the read bound, the per-revision failure — each
// leave an absence the judge reports, never a count.
func TestGatherApprovalsBranches(t *testing.T) {
	la := &levelArgs{track: level.TrackSource, owner: "acme", name: "widget", ref: "refs/heads/main"}

	revs := func(n int) []level.Revision {
		out := make([]level.Revision, 0, n)
		for i := range n {
			out = append(out, level.Revision{ID: fmt.Sprintf("%040d", i)})
		}

		return out
	}

	t.Run("a forge that cannot serve review history", func(t *testing.T) {
		out := command.NewLatch(&strings.Builder{})
		ev := &level.Evidence{Revisions: revs(1)}

		la.gatherApprovals(t.Context(), ev, &levelForge{}, out)

		if ev.Approvals != nil {
			t.Errorf("Approvals = %v, want nil", ev.Approvals)
		}
	})

	t.Run("no revisions means nothing to read", func(t *testing.T) {
		out := command.NewLatch(&strings.Builder{})
		ev := &level.Evidence{}

		la.gatherApprovals(t.Context(), ev, &approvalsForge{}, out)

		if ev.Approvals != nil {
			t.Errorf("Approvals = %v, want nil", ev.Approvals)
		}
	})

	t.Run("as many revisions as the bound are read", func(t *testing.T) {
		ev := &level.Evidence{Revisions: revs(200)}

		la.gatherApprovals(t.Context(), ev, &approvalsForge{}, command.NewLatch(&strings.Builder{}))

		if len(ev.Approvals) != 200 {
			t.Errorf("%d revision(s) read, want all 200", len(ev.Approvals))
		}
	})

	t.Run("the read bound is logged, never silent", func(t *testing.T) {
		var buf strings.Builder

		out := command.NewLatch(&buf)
		ev := &level.Evidence{Revisions: revs(201)}

		la.gatherApprovals(t.Context(), ev, &approvalsForge{}, out)

		if ev.Approvals != nil {
			t.Errorf("Approvals = %v, want nil past the bound", ev.Approvals)
		}

		const want = "level: 201 revisions exceed the 200-read bound for review history, so two-party review" +
			" stays unevaluated\n"
		if buf.String() != want {
			t.Errorf("said %q, want %q", buf.String(), want)
		}
	})

	t.Run("a failing read leaves that revision absent", func(t *testing.T) {
		out := command.NewLatch(&strings.Builder{})
		ev := &level.Evidence{Revisions: revs(2)}

		la.gatherApprovals(t.Context(), ev, &approvalsForge{partyErr: errors.New("HTTP 500")}, out)

		if len(ev.Approvals) != 0 {
			t.Errorf("Approvals = %v, want empty when every read failed", ev.Approvals)
		}
	})

	t.Run("counts land keyed by revision, absences stay absent", func(t *testing.T) {
		out := command.NewLatch(&strings.Builder{})
		ev := &level.Evidence{Revisions: revs(2)}
		f := &approvalsForge{
			parties: map[string]int{fmt.Sprintf("%040d", 0): 2},
			missing: map[string]bool{fmt.Sprintf("%040d", 1): true},
		}

		la.gatherApprovals(t.Context(), ev, f, out)

		if got := ev.Approvals[fmt.Sprintf("%040d", 0)]; got != 2 {
			t.Errorf("parties = %d, want 2", got)
		}

		if _, present := ev.Approvals[fmt.Sprintf("%040d", 1)]; present {
			t.Error("a revision with no change record gained a count")
		}
	})
}

// TestRecordSettlesReview: the walk is skipped exactly when the
// corroborated record already answers the question — a cost rule that
// must never trigger on the record alone.
func TestRecordSettlesReview(t *testing.T) {
	t.Parallel()

	review := "SLSA_SOURCE_SCS_TWO_PARTY_REVIEW"

	for _, tt := range []struct {
		name  string
		props []string
		live  *level.LiveRules
		want  bool
	}{
		{
			name:  "record plus corroborating rules settle it",
			props: []string{review},
			live:  &level.LiveRules{RequiredApprovals: 1},
			want:  true,
		},
		{
			name:  "rules that require more than one settle it too",
			props: []string{review},
			live:  &level.LiveRules{RequiredApprovals: 2},
			want:  true,
		},
		{
			name:  "the record alone settles nothing",
			props: []string{review},
			live:  nil,
		},
		{
			name:  "rules that require no review corroborate no review control",
			props: []string{review},
			live:  &level.LiveRules{Restrictive: true},
		},
		{
			name: "live rules without the recorded control settle nothing",
			live: &level.LiveRules{RequiredApprovals: 2},
		},
	} {
		if got := recordSettlesReview(tt.props, tt.live); got != tt.want {
			t.Errorf("%s: recordSettlesReview = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// TestAChainWithNoTipRecordsNothing: a measurement that reached no link
// carries no control.
func TestAChainWithNoTipRecordsNothing(t *testing.T) {
	t.Parallel()

	if got := tipProperties(&level.Evidence{Measured: &verify.Measured{}}); got != nil {
		t.Errorf("tipProperties = %q, want none", got)
	}
}

// TestHintedFirst: a hint moves an asset ahead of the rest in whatever
// case it is written, each half keeps the release's own order, and no
// asset is dropped.
func TestHintedFirst(t *testing.T) {
	t.Parallel()

	assets := []string{"widget", "Widget.SPDX.json", "checksums.txt", "widget.sbom.json"}

	for _, tt := range []struct {
		name  string
		hints []string
		want  []string
	}{
		{
			name:  "either hint moves its asset ahead",
			hints: []string{"spdx", "sbom"},
			want:  []string{"Widget.SPDX.json", "widget.sbom.json", "widget", "checksums.txt"},
		},
		{name: "a hint nothing carries", hints: []string{"manifest"}, want: assets},
	} {
		if got := hintedFirst(assets, tt.hints...); !slices.Equal(got, tt.want) {
			t.Errorf("%s: hintedFirst = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// TestReleaseSubjectsUnreadable: a listing the forge refused is an
// absence to report, naming which listing it was, and carries no
// release and no subject.
func TestReleaseSubjectsUnreadable(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		tag  string
		want string
	}{
		{name: "the releases", want: "this repository's releases could not be listed: the forge is down"},
		{
			name: "the assets", tag: "v1.0.0",
			want: "release v1.0.0 was found and its assets could not be listed: the forge is down",
		},
	} {
		la := &levelArgs{owner: "acme", name: "widget", tag: tt.tag}
		f := &levelForge{err: errors.New("the forge is down")}

		got := la.releaseSubjects(t.Context(), f, command.NewLatch(&strings.Builder{}))
		if got.missing != tt.want || got.tag != "" || got.subjects != nil {
			t.Errorf("%s: releaseSubjects = %+v, want only the absence %q", tt.name, got, tt.want)
		}
	}
}

// binaries is n assets that are nothing but bytes a build produced.
func binaries(n int) []string {
	out := make([]string, 0, n)
	for i := range n {
		out = append(out, fmt.Sprintf("binary-%02d", i))
	}

	return out
}

// serving is a forge whose files are the documents given, and whose every
// other asset is a binary.
func serving(assets []string, documents map[string]string) *unreadForge {
	f := &unreadForge{}
	f.files = map[string][]byte{}

	for _, name := range assets {
		f.files[name] = []byte("\x7fELF")
	}

	for name, document := range documents {
		f.files[name] = []byte(document)
	}

	return f
}

// tornForge serves what arrived of an asset beside the read's error.
type tornForge struct{ *unreadForge }

func (f tornForge) Asset(ctx context.Context, owner, repo, tag, name string) ([]byte, error) {
	raw, err := f.unreadForge.Asset(ctx, owner, repo, tag, name)

	return raw, errors.Join(err, errors.New("unexpected EOF"))
}

// TestInventoriesFoundByContent: an inventory named anything is found by
// its bytes; the name hint orders the probe, never gates it; and a search
// the bound stopped says so rather than reading as absence.
func TestInventoriesFoundByContent(t *testing.T) {
	t.Parallel()

	const (
		spdx      = `{"spdxVersion":"SPDX-2.3","packages":[]}`
		cyclonedx = `{"bomFormat":"CycloneDX"}`
	)

	for _, tt := range []struct {
		name      string
		assets    []string
		documents map[string]string
		found     []string
		stopped   bool
	}{
		{
			name: "a producer's own filename is not required", assets: []string{"deps.json"},
			documents: map[string]string{"deps.json": spdx}, found: []string{"deps.json"},
		},
		{
			name: "an SPDX name is probed first", assets: append(binaries(20), "w.SPDX"),
			documents: map[string]string{"w.SPDX": spdx}, found: []string{"w.SPDX"},
		},
		{
			name: "a CycloneDX name is probed first", assets: append(binaries(20), "w.cyclonedx"),
			documents: map[string]string{"w.cyclonedx": cyclonedx}, found: []string{"w.cyclonedx"},
		},
		{
			name: "a name that says sbom is probed first", assets: append(binaries(20), "sbom-w.json"),
			documents: map[string]string{"sbom-w.json": spdx}, found: []string{"sbom-w.json"},
		},
		{
			name: "a document of both formats", assets: []string{"deps.json"},
			documents: map[string]string{"deps.json": `{"spdxVersion":"SPDX-2.3","bomFormat":"CycloneDX"}`},
			found:     []string{"deps.json"},
		},
		{
			name: "one found lifts the bound off the rest", assets: append(binaries(20), "w.spdx", "deps.json"),
			documents: map[string]string{"w.spdx": spdx, "deps.json": spdx}, found: []string{"deps.json", "w.spdx"},
		},
		{name: "as many assets as the bound, all read", assets: binaries(12)},
		{name: "one asset more than the bound", assets: binaries(13), stopped: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var said, want strings.Builder

			la := &levelArgs{owner: "acme", name: "widget"}
			f := serving(tt.assets, tt.documents)

			got := la.inventories(t.Context(), f, "v1.0.0", tt.assets, command.NewLatch(&said))
			if found := slices.Sorted(maps.Keys(got.found)); !slices.Equal(found, tt.found) || len(got.unread) != 0 {
				t.Errorf("found %q, unread %v, want %q and none", found, got.unread, tt.found)
			}

			if tt.stopped {
				want.WriteString("level: release v1.0.0: stopped looking for an inventory after 12 asset(s)\n")
			}

			if got.stopped != tt.stopped || said.String() != want.String() {
				t.Errorf("stopped = %v, said %q, want %v and %q", got.stopped, said.String(), tt.stopped, want.String())
			}
		})
	}
}

// TestAnUnreadInventoryDoesNotEndTheSearch: the assets after one that
// could not be read are read.
func TestAnUnreadInventoryDoesNotEndTheSearch(t *testing.T) {
	t.Parallel()

	assets := []string{"a.spdx.json", "b.spdx.json"}
	f := serving(assets, map[string]string{"b.spdx.json": `{"spdxVersion":"SPDX-2.3"}`})
	f.assetErrs = map[string]error{"a.spdx.json": errors.New("HTTP 403")}

	la := &levelArgs{owner: "acme", name: "widget"}

	got := la.inventories(t.Context(), f, "v1.0.0", assets, command.NewLatch(&strings.Builder{}))
	if len(got.found) != 1 || got.found["b.spdx.json"] == nil || len(got.unread) != 1 || got.unread["a.spdx.json"] == nil {
		t.Errorf("found %v, unread %v, want one of each", got.found, got.unread)
	}
}

// TestManifestsFoundByContent: the two manifests a release may carry are
// each looked for in as many assets as the bound allows, the evidence
// manifest in those whose name says manifest first; a search that ended
// short of the last asset says so, and bytes that arrived with an error
// are no manifest.
func TestManifestsFoundByContent(t *testing.T) {
	t.Parallel()

	const digests = "checksums"

	published := string(iiifFixture(t, "evidence-manifest.json.published"))
	documents := map[string]string{
		digests: linuxDigest + "  widget\n", "release.json": published, "evidence-manifest.json": published,
	}

	for _, tt := range []struct {
		name   string
		assets []string
		torn   bool
		// digests and evidence are whether each manifest was found, and
		// stopped whether the bound ended the search for either not found.
		digests, evidence, stopped bool
	}{
		{
			name: "each the last the bound allows", assets: append(binaries(10), digests, "release.json"),
			digests: true, evidence: true,
		},
		{name: "neither in as many as the bound", assets: binaries(12)},
		{name: "neither in one more", assets: binaries(13), stopped: true},
		{
			name: "a name that says manifest is probed first", assets: append(binaries(20), "evidence-manifest.json"),
			evidence: true, stopped: true,
		},
		{
			name: "each after an asset that cannot be read", assets: []string{"unread", digests, "release.json"},
			digests: true, evidence: true,
		},
		{name: "reads that tore", assets: []string{digests, "release.json"}, torn: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var (
				said strings.Builder
				want string
			)

			release := serving(tt.assets, documents)
			release.assetErrs = map[string]error{"unread": errors.New("HTTP 403")}

			var f gh.Forge = release
			if tt.torn {
				f = tornForge{release}
			}

			la := &levelArgs{owner: "acme", name: "widget"}

			if got := la.findManifest(t.Context(), f, "v1.0.0", tt.assets, command.NewLatch(&said)); (got != nil) != tt.digests {
				t.Errorf("findManifest = %v, want one found = %v", got, tt.digests)
			}

			if tt.stopped {
				want = "level: release v1.0.0: stopped looking for a digest manifest after 12 asset(s)\n"
			}

			if said.String() != want {
				t.Errorf("said %q, want %q", said.String(), want)
			}

			got := la.findEvidenceManifest(t.Context(), f, "v1.0.0", tt.assets)
			if (got.manifest != nil) != tt.evidence || got.stopped != (tt.stopped && !tt.evidence) {
				t.Errorf("findEvidenceManifest = %+v, want one found = %v", got, tt.evidence)
			}
		})
	}
}

// TestParseDigestManifest: every line is a sha256sum record or the
// document is no manifest, because a partial read invents a subject set.
func TestParseDigestManifest(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, text string
		want       map[string]string
	}{
		{
			name: "text and binary records, and a blank line",
			text: linuxDigest + "  widget_linux\n\n" + darwinDigest + " *widget_darwin\n",
			want: map[string]string{"widget_linux": linuxDigest, "widget_darwin": darwinDigest},
		},
		{name: "a digest of nothing", text: linuxDigest + "\n"},
		{name: "a record of two names", text: linuxDigest + "  widget linux\n"},
		{name: "a first field that is no digest", text: linuxDigest + "  widget\nsha256  widget\n"},
	} {
		if got := parseDigestManifest(tt.text); !maps.Equal(got, tt.want) {
			t.Errorf("%s: parseDigestManifest = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// TestNewestRelease: the highest version wins wherever it is listed, and
// a tag that is no version is passed over.
func TestNewestRelease(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		tags []string
		want string
	}{
		{[]string{"nightly", "v1.0.0", "v1.10.0", "v1.9.0"}, "v1.10.0"},
		{[]string{"2.0.0", "v1.0.0"}, "2.0.0"},
		{[]string{"nightly"}, ""},
		// One v spells a version, and a second is another name.
		{[]string{"vv2.0.0", "v1.0.0"}, "v1.0.0"},
		{[]string{"vv1.0.0"}, ""},
	} {
		if got := newestRelease(tt.tags); got != tt.want {
			t.Errorf("newestRelease(%q) = %q, want %q", tt.tags, got, tt.want)
		}
	}
}

// TestProducerControlsDecidableGround: ownership is derived only where
// a coordinate can carry it — the default registry, and the subject's
// own forge namespace. Everywhere else is a named unknown.
func TestProducerControlsDecidableGround(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		location string
		want     ownership
	}{
		{"the default golang registry", upstreamDefault},
		{"https://github.com/acme/mirror", ownedByProducer},
		{"https://GitHub.com/ACME/mirror", ownedByProducer},
		{"https://github.com/stranger/mirror", upstreamDefault},
		// A stranger's host carrying the producer's name in a path once
		// read as producer-owned through a substring match.
		{"https://evil.example/acme/mirror", unknownHost},
		{"https://mirror.acme.example/go", unknownHost},
		{"git+https://github.com/acme/dep", ownedByProducer},
		{"github.com/acme/dep", ownedByProducer},
		{"https://github.com:443/acme/dep", ownedByProducer},
		{"https://github.com//acme/dep", ownedByProducer},
	} {
		if got := producerControls(tt.location, "acme"); got != tt.want {
			t.Errorf("producerControls(%q) = %v, want %v", tt.location, got, tt.want)
		}
	}
}

// TestModuleOf: the module match is bounded on both sides, so a
// dependency that merely extends the module's name is never mistaken
// for the module itself.
func TestModuleOf(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		s    string
		want bool
	}{
		{"pkg:golang/github.com/acme/widget@v1.0.0", true},
		{"pkg:golang/github.com/acme/widget/v2@v2.0.0", true},
		{"acme/widget", true},
		{"git:Acme/Widget#v1", true},
		{"pkg:golang/github.com/my-acme/widget@v1.0.0", false},
		{"acme/widget-utils and acme/widget", false},
		{"/acme/widget-utils/acme/widget", true},
		{"acmewidget", false},
		{"pkg:golang/github.com/acme/widget-utils@v1.0.0", false},
		{"pkg:golang/github.com/other/acme/widget@v1.0.0", true},
		{"pkg:golang/example.com/dep@v1.0.0", false},
	} {
		if got := moduleOf("acme", "Widget").MatchString(tt.s); got != tt.want {
			t.Errorf("acme/Widget is in %q = %v, want %v", tt.s, got, tt.want)
		}
	}
}

// TestPackageSource: a package was fetched from where its package URL
// says, or from its download location where no URL says; a location that
// is one of SPDX's words for none is none.
func TestPackageSource(t *testing.T) {
	t.Parallel()

	const mirror = "https://github.com/acme/mirror"

	for _, tt := range []struct {
		name, pkg, want string
	}{
		{"a bare package URL", `{"externalRefs":[{"referenceLocator":"pkg:cargo/dep@1"}]}`, "the default cargo registry"},
		{
			"a package URL naming its repository",
			`{"externalRefs":[{"referenceLocator":"pkg:cargo/dep@1?arch=arm64&repository_url=` + mirror + `"}]}`, mirror,
		},
		{
			"a package URL naming no repository",
			`{"externalRefs":[{"referenceLocator":"pkg:cargo/dep@1?repository_url="}]}`, "the default cargo registry",
		},
		{
			"a locator before the package URL",
			`{"externalRefs":[{"referenceLocator":"cpe:2.3/a:dep"},{"referenceLocator":"pkg:cargo/dep@1"}]}`,
			"the default cargo registry",
		},
		{
			"a package URL of no type, beside a location",
			`{"downloadLocation":"` + mirror + `","externalRefs":[{"referenceLocator":"pkg:/dep"}]}`, mirror,
		},
		{
			"a package URL of a type and no name, beside a location",
			`{"downloadLocation":"` + mirror + `","externalRefs":[{"referenceLocator":"pkg:cargo"}]}`, mirror,
		},
		{
			"a package URL whose qualifiers are none", `{"externalRefs":[{"referenceLocator":"pkg:cargo/dep@1?"}]}`,
			"the default cargo registry",
		},
		{
			"a package URL of nothing, beside a location",
			`{"downloadLocation":"` + mirror + `","externalRefs":[{"referenceLocator":"pkg:"}]}`, mirror,
		},
		{"no location", `{"name":"dep"}`, ""},
		{"a location nobody asserts", `{"downloadLocation":"NOASSERTION"}`, ""},
		{"a location there is none of", `{"downloadLocation":"NONE"}`, ""},
		{"a repository with no address", `{"downloadLocation":"git+."}`, ""},
	} {
		got := packagesOf([]byte(`{"packages":[` + tt.pkg + `]}`))
		if len(got) != 1 || got[0].source() != tt.want {
			t.Errorf("%s: %+v, want one package from %q", tt.name, got, tt.want)
		}
	}
}

// TestGatherSources: every location the inventories record is placed
// once, beside what another surface recorded, and the artifact's own
// package, a package from nowhere and a document that is no inventory
// place none.
func TestGatherSources(t *testing.T) {
	t.Parallel()

	const (
		mirror   = "https://github.com/acme/mirror"
		packages = `{"packages":[` +
			`{"name":"nowhere"},` +
			`{"name":"acme/widget","downloadLocation":"https://own.example/by-name"},` +
			`{"externalRefs":[{"referenceLocator":"pkg:golang/github.com/acme/widget@v1"}]},` +
			`{"name":"a","downloadLocation":"https://z.example/a"},` +
			`{"name":"b","downloadLocation":"https://b.example/b"},` +
			`{"name":"c","downloadLocation":"https://b.example/b"},` +
			`{"name":"d","downloadLocation":"` + mirror + `"},` +
			`{"externalRefs":[{"referenceLocator":"pkg:cargo/dep@1"}]}]}`
	)

	la := &levelArgs{owner: "acme", name: "widget"}

	for _, tt := range []struct {
		name         string
		ev           level.Evidence
		inventory    string
		sources      map[string]bool
		unrecognised []string
	}{
		{
			name: "one surface", inventory: packages,
			sources:      map[string]bool{mirror: true, "the default cargo registry": false},
			unrecognised: []string{"https://b.example/b", "https://z.example/a"},
		},
		{
			name: "a second surface", inventory: packages,
			ev: level.Evidence{
				DependencySources:   map[string]bool{"the default npm registry": false},
				UnrecognisedSources: []string{"https://m.example/m", "https://z.example/a"},
			},
			sources: map[string]bool{
				mirror: true, "the default cargo registry": false, "the default npm registry": false,
			},
			unrecognised: []string{"https://b.example/b", "https://m.example/m", "https://z.example/a"},
		},
		{
			// Read, and none of it placed: not the same as never read.
			name: "only a host nobody can place", inventory: `{"packages":[{"downloadLocation":"https://z.example/a"}]}`,
			sources: map[string]bool{}, unrecognised: []string{"https://z.example/a"},
		},
		{name: "nothing recorded", inventory: `{"packages":[{"name":"nowhere"}]}`},
		{name: "a document that is no inventory", inventory: `"spdxVersion"`},
	} {
		ev := tt.ev
		la.gatherSources(&ev, map[string][]byte{"widget.spdx.json": []byte(tt.inventory)})

		if !reflect.DeepEqual(ev.DependencySources, tt.sources) || !slices.Equal(ev.UnrecognisedSources, tt.unrecognised) {
			t.Errorf("%s: sources %v, unrecognised %q, want %v and %q",
				tt.name, ev.DependencySources, ev.UnrecognisedSources, tt.sources, tt.unrecognised)
		}
	}
}

// A compile-time seam check: the scripted forges must satisfy the
// surfaces the gatherers assert to.
var (
	_ gh.RulesReader     = (*rulesForge)(nil)
	_ gh.ApprovalsReader = (*approvalsForge)(nil)
)
