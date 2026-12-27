// The full-depth leg's guard branches: pin derivation (the two-hop
// stranger's read), the engine refusals mapping into the taxonomy,
// and the presence-findings yield. The engine
// itself is proven in internal/verify; here it is a scripted seam.

package assert_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/evidence"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/placeholder"
	"github.com/monumental-archive/stele/internal/placeholder/placeholdertest"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/verify"
)

const (
	machineryPin40 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	signerPin40    = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	tagSHA40       = "cccccccccccccccccccccccccccccccccccccccc"
)

// fakeDeep scripts the verify engine seam and records the pins each
// call received — the pin derivation is the logic under test.
type fakeDeep struct {
	releaseErr, vsaErr error
	sourceErr          error
	sourceEnvelopes    []string
	sourcePins         []verify.Pins
	releasePins        []verify.Pins
	vsaPins            []verify.Pins
	demands            []verify.EnrichmentDemand
	subjects           int
	names              []string
	sboms              []verify.SBOMs
	released           []verify.Published
	judged             []verify.Contents
}

func (d *fakeDeep) Release(
	_ context.Context, _ verify.Coords, rel *verify.Published, pins verify.Pins, _ *verify.StoreView,
) error {
	d.releasePins = append(d.releasePins, pins)
	d.released = append(d.released, *rel)
	d.subjects = len(rel.Contents.Subjects)

	for _, s := range rel.Contents.Subjects {
		d.names = append(d.names, s.Name)
	}
	d.sboms = append(d.sboms, rel.SBOMs)

	return d.releaseErr
}

func (d *fakeDeep) SourceVSA(_ context.Context, _ verify.Coords, envelope []byte, pins verify.Pins) error {
	d.sourceEnvelopes = append(d.sourceEnvelopes, string(envelope))
	d.sourcePins = append(d.sourcePins, pins)

	return d.sourceErr
}

func (d *fakeDeep) VSA(
	_ context.Context,
	_ verify.Coords, contents verify.Contents, pins verify.Pins, _ *verify.StoreView, demand verify.EnrichmentDemand,
) error {
	d.judged = append(d.judged, contents)
	d.vsaPins = append(d.vsaPins, pins)
	d.demands = append(d.demands, demand)

	return d.vsaErr
}

// deepForge is completeRelease plus what full depth reads: a checksum
// manifest with real subjects, the caller's publish workflow carrying
// the canon pin, and the canon's publish workflow carrying the signer
// pin.
func deepForge() *fakeForge {
	f := completeRelease()
	// Evidence documents ride the checksum manifest beside the
	// artifacts and must all be excluded from the subject set: the
	// umbrella, a class bundle, a prefixed asset, a declared-suffix
	// document, and the contract manifest.
	f.assetBytes["widget@v1.0.0"]["checksums.txt"] = "" +
		subjectDigest + "  widget-v1.0.0.tar.gz\n" +
		strings.Repeat("d", 64) + "  app.spdx.json\n" +
		strings.Repeat("e", 64) + "  attestations.intoto.jsonl\n" +
		strings.Repeat("e", 64) + "  attestations-image.intoto.jsonl\n" +
		strings.Repeat("e", 64) + "  attestations-extimg-pg17.tar.gz\n" +
		strings.Repeat("e", 64) + "  RUSTSEC-2021-0127.openvex.json\n" +
		strings.Repeat("e", 64) + "  evidence-manifest.json\n"
	f.tagCommits = map[string]string{"v1.0.0": tagSHA40}
	f.files = map[string]string{
		"widget:v1.0.0:.github/workflows/publish.yml": "jobs:\n  publish:\n" +
			"    uses: acme/canon/.github/workflows/publish.yml@" + machineryPin40 + " # v1.2.3\n",
		"canon:" + machineryPin40 + ":.github/workflows/publish.yml": "jobs:\n  sign:\n" +
			"    uses: acme/signer/.github/workflows/sign.yml@" + signerPin40 + "\n",
	}

	return f
}

func runDeepWalk(t *testing.T, f *fakeForge, deep *fakeDeep) *report.Report {
	t.Helper()

	return runDeepWalkPolicy(t, f, deep, loadTestPolicy(t))
}

func runDeepWalkPolicy(t *testing.T, f *fakeForge, deep *fakeDeep, pol *assert.Policy) *report.Report {
	t.Helper()

	full, err := assert.NewFullDepth(deep, f,
		placeholdertest.Repository(t, "acme/canon/.github/workflows/verify-release.yml"),
		placeholdertest.Repository(t, "acme/signer/.github/workflows/sign.yml"))
	if err != nil {
		t.Fatal(err)
	}

	rep, err := assert.Evidence(t.Context(), pol, orgPop(t, f, nil), f, &fakeAttestor{},
		report.NewJournal(), nil, full, func(string, ...any) {})
	if err != nil {
		t.Fatalf("Evidence: %v", err)
	}

	return rep
}

func TestDepthFull(t *testing.T) {
	t.Parallel()

	t.Run("a clean release passes with pins derived from the trees", func(t *testing.T) {
		t.Parallel()

		deep := &fakeDeep{}

		rep := runDeepWalk(t, deepForge(), deep)
		if rep.Verdict() != report.VerdictPass {
			t.Fatalf("verdict = %s, findings: %+v", rep.Verdict(), rep.Findings())
		}

		want := verify.Pins{Machinery: machineryPin40, Signer: signerPin40}
		if len(deep.releasePins) != 1 || deep.releasePins[0] != want {
			t.Fatalf("release pins = %+v, want %+v — the two-hop derivation is the contract",
				deep.releasePins, want)
		}

		if len(deep.vsaPins) != 1 || deep.vsaPins[0] != want {
			t.Fatalf("vsa pins = %+v, want %+v", deep.vsaPins, want)
		}

		if deep.subjects != 1 {
			t.Fatalf("engine saw %d subjects, want the one artifact — the SBOM is a decision candidate",
				deep.subjects)
		}
	})

	t.Run("the canon's own release pins the tag commit", func(t *testing.T) {
		t.Parallel()

		f := deepForge()
		f.repos = []string{"canon"}
		f.tags = map[string][]string{"canon": {"v1.0.0"}}
		f.assets["canon@v1.0.0"] = f.assets["widget@v1.0.0"]
		f.assetBytes["canon@v1.0.0"] = f.assetBytes["widget@v1.0.0"]
		f.tagCommits = map[string]string{"v1.0.0": tagSHA40}
		canonWF := f.files["canon:"+machineryPin40+":.github/workflows/publish.yml"]
		f.files["canon:"+tagSHA40+":.github/workflows/publish.yml"] = canonWF
		// The machinery's own releases run through its self stub, which
		// calls the reusable locally (evidence.publish.selfStubPath).
		f.files["canon:v1.0.0:.github/workflows/self-publish.yml"] = "jobs:\n  publish:\n" +
			"    uses: ./.github/workflows/publish.yml\n"

		deep := &fakeDeep{}

		rep := runDeepWalk(t, f, deep)
		if rep.Verdict() != report.VerdictPass {
			t.Fatalf("verdict = %s, findings: %+v", rep.Verdict(), rep.Findings())
		}

		want := verify.Pins{Machinery: tagSHA40, Signer: signerPin40}
		if len(deep.releasePins) != 1 || deep.releasePins[0] != want {
			t.Fatalf("release pins = %+v, want the tag commit %+v", deep.releasePins, want)
		}
	})
}

func TestDepthFullRefusals(t *testing.T) {
	t.Parallel()

	t.Run("a release engine refusal reddens under deep", func(t *testing.T) {
		t.Parallel()

		deep := &fakeDeep{releaseErr: errors.New("provenance bundle refused")}

		rep := runDeepWalk(t, deepForge(), deep)
		if rep.Verdict() != report.VerdictFail {
			t.Fatalf("verdict = %s, want FAIL", rep.Verdict())
		}

		if got := rep.Findings(); len(got) != 1 || got[0].Assertion != "deep" {
			t.Fatalf("findings = %+v, want one deep finding", got)
		}
	})

	t.Run("a verdict engine refusal reddens under vsa:deep", func(t *testing.T) {
		t.Parallel()

		deep := &fakeDeep{vsaErr: errors.New("verdict bundle refused")}

		rep := runDeepWalk(t, deepForge(), deep)
		if rep.Verdict() != report.VerdictFail {
			t.Fatalf("verdict = %s, want FAIL", rep.Verdict())
		}

		if got := rep.Findings(); len(got) != 1 || got[0].Assertion != "vsa:deep" {
			t.Fatalf("findings = %+v, want one vsa:deep finding", got)
		}
	})

	t.Run("presence-level verdict findings silence the deep verdict check", func(t *testing.T) {
		t.Parallel()

		f := deepForge()
		f.store = nil // the store is empty: presence reds every subject digest

		deep := &fakeDeep{vsaErr: errors.New("would double-red")}

		rep := runDeepWalk(t, f, deep)
		if rep.Verdict() != report.VerdictFail {
			t.Fatalf("verdict = %s, want FAIL from presence", rep.Verdict())
		}

		if len(deep.vsaPins) != 0 {
			t.Fatal("the deep verdict check ran despite presence findings — it must yield to the taxonomy")
		}
	})

	t.Run("an unreadable checksum manifest is a deep finding, not a walk failure", func(t *testing.T) {
		t.Parallel()

		f := deepForge()
		delete(f.assetBytes["widget@v1.0.0"], "checksums.txt")

		rep := runDeepWalk(t, f, &fakeDeep{})
		if rep.Verdict() != report.VerdictFail {
			t.Fatalf("verdict = %s, want FAIL", rep.Verdict())
		}
	})

	t.Run("a manifest pinning nothing refuses to verify nothing", func(t *testing.T) {
		t.Parallel()

		f := deepForge()
		f.assetBytes["widget@v1.0.0"]["checksums.txt"] = "not a manifest\n"

		deep := &fakeDeep{}

		rep := runDeepWalk(t, f, deep)
		if rep.Verdict() != report.VerdictFail || len(deep.releasePins) != 0 {
			t.Fatalf("verdict = %s, engine calls = %d — an empty manifest must red before the engine",
				rep.Verdict(), len(deep.releasePins))
		}
	})

	t.Run("no canon pin on the publish workflow is a deep finding", func(t *testing.T) {
		t.Parallel()

		f := deepForge()
		f.files["widget:v1.0.0:.github/workflows/publish.yml"] = "jobs: {}\n"

		rep := runDeepWalk(t, f, &fakeDeep{})
		if rep.Verdict() != report.VerdictFail {
			t.Fatalf("verdict = %s — an underivable identity must not pass", rep.Verdict())
		}
	})

	t.Run("no signer pin in the canon at the pin is a deep finding", func(t *testing.T) {
		t.Parallel()

		f := deepForge()
		f.files["canon:"+machineryPin40+":.github/workflows/publish.yml"] = "jobs: {}\n"

		rep := runDeepWalk(t, f, &fakeDeep{})
		if rep.Verdict() != report.VerdictFail {
			t.Fatalf("verdict = %s — an underivable signer must not pass", rep.Verdict())
		}
	})
}

// TestDepthHoldsAReleaseToItsTag: the engine is handed the commit the
// tag points at and the stance a declared evidence section claims. A
// commit nobody could read is no commit to judge by: the read's own
// finding, or, where the run could not see, no finding at all.
func TestDepthHoldsAReleaseToItsTag(t *testing.T) {
	t.Parallel()

	t.Run("handed over", func(t *testing.T) {
		t.Parallel()

		deep := &fakeDeep{}
		runDeepWalk(t, deepForge(), deep)

		if len(deep.released) != 1 || deep.released[0].Commit != tagSHA40 ||
			deep.released[0].Contents.Coverage != verify.CoverageExact {
			t.Errorf("the engine was handed %+v, want the tag's commit and exact coverage", deep.released)
		}

		if len(deep.judged) != 1 || deep.judged[0].Coverage != verify.CoverageExact {
			t.Errorf("the verdict was judged over %+v, want exact coverage", deep.judged)
		}
	})

	t.Run("a tag that is not there", func(t *testing.T) {
		t.Parallel()

		f, deep := deepForge(), &fakeDeep{}
		f.tagCommits = nil

		found := runDeepWalk(t, f, deep).Findings()
		if len(found) != 1 || found[0].Assertion != "deep" ||
			found[0].Detail != "the tag's commit is unreadable: no tag commit scripted for v1.0.0" {
			t.Errorf("findings = %+v, want the unreadable commit alone", found)
		}

		if len(deep.released)+len(deep.judged) != 0 {
			t.Error("the engine judged a release at no commit")
		}
	})

	t.Run("a tag this run could not read", func(t *testing.T) {
		t.Parallel()

		f, deep := deepForge(), &fakeDeep{}
		f.torn = map[string]error{"TagCommit": gh.ErrForbidden}

		full, err := assert.NewFullDepth(deep, f,
			placeholdertest.Repository(t, "acme/canon/.github/workflows/verify-release.yml"),
			placeholdertest.Repository(t, "acme/signer/.github/workflows/sign.yml"))
		if err != nil {
			t.Fatal(err)
		}

		_, err = assert.Evidence(t.Context(), loadTestPolicy(t), orgPop(t, f, nil), f, &fakeAttestor{},
			report.NewJournal(), nil, full, func(string, ...any) {})
		if !errors.Is(err, gh.ErrForbidden) || !strings.Contains(err.Error(), "cannot read widget@v1.0.0's tag commit") {
			t.Errorf("Evidence = %v, want the read this run could not make", err)
		}
	})
}

// TestCoverageFollowsTheDeclaration: the evidence section is the one
// thing that sets the stance.
func TestCoverageFollowsTheDeclaration(t *testing.T) {
	t.Parallel()

	var undeclared *assert.EvidencePolicy
	if got := undeclared.Coverage(); got != verify.CoverageListed {
		t.Errorf("no evidence section: %q, want listed", got)
	}

	if got := loadTestPolicy(t).Evidence.Coverage(); got != verify.CoverageExact {
		t.Errorf("an evidence section: %q, want exact", got)
	}
}

// TestDepthSaysWhyTheVerdictWasNotAskedFor: a verdict check that yields to
// what presence found says so, since nothing else in the run would.
func TestDepthSaysWhyTheVerdictWasNotAskedFor(t *testing.T) {
	t.Parallel()

	f, deep := deepForge(), &fakeDeep{}
	f.store = nil

	full, err := assert.NewFullDepth(deep, f,
		placeholdertest.Repository(t, "acme/canon/.github/workflows/verify-release.yml"),
		placeholdertest.Repository(t, "acme/signer/.github/workflows/sign.yml"))
	if err != nil {
		t.Fatal(err)
	}

	var said []string

	if _, err := assert.Evidence(t.Context(), loadTestPolicy(t), orgPop(t, f, nil), f, &fakeAttestor{},
		report.NewJournal(), nil, full, func(format string, args ...any) {
			said = append(said, fmt.Sprintf(format, args...))
		}); err != nil {
		t.Fatal(err)
	}

	const want = "assert: evidence: widget@v1.0.0 has presence-level verdict findings — deep verdict check yields to them"
	if reads(said, want) != 1 {
		t.Errorf("said %q, want %q once", said, want)
	}
}

func TestDepthFullBounds(t *testing.T) {
	t.Parallel()

	t.Run("an unreadable tag commit on the canon's own release is a deep finding", func(t *testing.T) {
		t.Parallel()

		f := deepForge()
		f.repos = []string{"canon"}
		f.tags = map[string][]string{"canon": {"v1.0.0"}}
		f.assets["canon@v1.0.0"] = f.assets["widget@v1.0.0"]
		f.assetBytes["canon@v1.0.0"] = f.assetBytes["widget@v1.0.0"]
		f.tagCommits = nil

		rep := runDeepWalk(t, f, &fakeDeep{})
		if rep.Verdict() != report.VerdictFail {
			t.Fatalf("verdict = %s — an unpinnable canon release must not pass", rep.Verdict())
		}
	})

	t.Run("a malformed verifier workflow refuses at construction", func(t *testing.T) {
		t.Parallel()

		_, err := assert.NewFullDepth(&fakeDeep{}, deepForge(),
			placeholdertest.Repository(t, "not-a-workflow"),
			placeholdertest.Repository(t, "s"))
		if err == nil {
			t.Fatal("NewFullDepth accepted a workflow that names no owner/repo")
		}
	})

	t.Run("no tag resolver refuses at construction", func(t *testing.T) {
		t.Parallel()

		_, err := assert.NewFullDepth(&fakeDeep{}, nil,
			placeholder.Repository{},
			placeholdertest.Repository(t, "{owner}/{repo}/.github/workflows/release.yml"))
		if err == nil || err.Error() != "full depth needs a tag resolver: the pins are read through git" {
			t.Fatalf("NewFullDepth = %v, want the missing resolver named", err)
		}
	})
}

// TestDepthSelfAttesting covers the #82 topology on the full-depth
// leg: templated signer identity, verdict obligation undeclared.
// TestDepthClassDemand pins the wire (stele#122): class enrichment
// names reach the engine as the demand.
func TestDepthClassDemand(t *testing.T) {
	t.Parallel()

	// The class-keyed half (stele#122): the walk's demand carries
	// what the release's declared classes owe, derived from the
	// policy — never a boolean, never re-derived at the engine.
	polJSON := strings.Replace(testPolicyJSON,
		`"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}`,
		`"oci-image": {"bundles": ["attestations-image.intoto.jsonl"], "enrichment": ["base-images"]}`, 1)

	pol, err := loadPolicy(polJSON)
	if err != nil {
		t.Fatal(err)
	}

	f := deepForge()
	deep := &fakeDeep{}
	full, ferr := assert.NewFullDepth(deep, f,
		placeholdertest.Repository(t, "acme/canon/.github/workflows/verify-release.yml"),
		placeholdertest.Repository(t, "acme/signer/.github/workflows/sign.yml"))
	if ferr != nil {
		t.Fatal(ferr)
	}

	rep, rerr := assert.Evidence(t.Context(), pol, orgPop(t, f, nil), f, &fakeAttestor{},
		report.NewJournal(), nil, full,
		func(string, ...any) {})
	if rerr != nil {
		t.Fatal(rerr)
	}

	if rep.Verdict() != report.VerdictPass {
		t.Fatalf("verdict = %s, findings: %+v", rep.Verdict(), rep.Findings())
	}

	// Keyed by artifact, not by release (stele#206): the demand names
	// the tarball the manifest attributed to oci-image, and nothing
	// else in the release is asked for that class's names.
	if len(deep.demands) != 1 ||
		!slices.Equal(deep.demands[0].ByArtifact["widget-v1.0.0.tar.gz"], []string{"base-images"}) {
		t.Fatalf("demands = %+v, want the oci-image class's base-images on the attributed artifact", deep.demands)
	}
}

// enrichedDeepPolicy is the deep-walk policy with an enrichment name
// on oci-image.
func enrichedDeepPolicy(t *testing.T) *assert.Policy {
	t.Helper()

	polJSON := strings.Replace(testPolicyJSON,
		`"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}`,
		`"oci-image": {"bundles": ["attestations-image.intoto.jsonl"], "enrichment": ["base-images"]}`, 1)

	pol, err := loadPolicy(polJSON)
	if err != nil {
		t.Fatal(err)
	}

	return pol
}

// deepRun is one full-depth walk: the sealed report, and everything the
// walk said out loud.
type deepRun struct {
	rep  *report.Report
	said string
}

// runDeepDemand walks one release at full depth.
func runDeepDemand(t *testing.T, f *fakeForge, deep *fakeDeep, pol *assert.Policy, declared ...report.Exception,
) deepRun {
	t.Helper()

	full, err := assert.NewFullDepth(deep, f,
		placeholdertest.Repository(t, "acme/canon/.github/workflows/verify-release.yml"),
		placeholdertest.Repository(t, "acme/signer/.github/workflows/sign.yml"))
	if err != nil {
		t.Fatal(err)
	}

	var said strings.Builder

	rep, err := assert.Evidence(t.Context(), pol, orgPop(t, f, nil), f, &fakeAttestor{},
		report.NewJournal(declared...), nil, full,
		func(format string, args ...any) { fmt.Fprintf(&said, format+"\n", args...) })
	if err != nil {
		t.Fatalf("Evidence: %v", err)
	}

	return deepRun{rep: rep, said: said.String()}
}

// encoded renders a sealed report as the document a consumer reads.
func encoded(t *testing.T, rep *report.Report) string {
	t.Helper()

	var doc strings.Builder
	if err := rep.Encode(&doc); err != nil {
		t.Fatalf("Encode: %v", err)
	}

	return doc.String()
}

// TestDepthAttributionDefects is ruling (a) on stele#206: attribution is
// OWED. A manifest that did not attribute an artifact is broken derived
// state — a finding, and the artifact stays held to the whole declared
// set, because omission must not buy leniency.
func TestDepthAttributionDefects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		manifest string
		want     string
	}{
		{
			name: "an artifact the manifest does not list",
			manifest: `{"schema": ` + strconv.Itoa(evidence.Schema) + `, "classes": ["oci-image"], ` +
				`"storeVsa": true, "machineryVersion": "9.9.9", "entries": [` +
				manifestEntry("somewhere-else.tar.gz", "build-subject", "oci-image", "linux-amd64") + `]}`,
			want: "the evidence manifest attributes it to no class — held to the whole declared set (base-images)",
		},
		{
			name: "an artifact attributed to a class the policy does not define",
			manifest: `{"schema": ` + strconv.Itoa(evidence.Schema) + `, "classes": ["conjured"], ` +
				`"storeVsa": true, "machineryVersion": "9.9.9", "entries": [` +
				manifestEntry("widget-v1.0.0.tar.gz", "build-subject", "conjured", "linux-amd64") + `]}`,
			want: `built by class "conjured", which the policy does not define`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			pol := enrichedDeepPolicy(t)
			f := deepForge()
			f.assetBytes["widget@v1.0.0"]["evidence-manifest.json"] = tt.manifest

			run := runDeepDemand(t, f, &fakeDeep{}, pol)

			if run.rep.Verdict() != report.VerdictFail {
				t.Fatalf("verdict = %s, want a finding on a manifest that did not attribute", run.rep.Verdict())
			}

			found := run.rep.Findings()

			var got *report.Finding

			for i := range found {
				if found[i].Assertion == "manifest:attribution" {
					got = &found[i]

					break
				}
			}

			if got == nil {
				t.Fatalf("no manifest:attribution finding, findings: %+v", found)
			}

			if !strings.Contains(got.Detail, tt.want) || !strings.Contains(got.Detail, "widget-v1.0.0.tar.gz") {
				t.Fatalf("finding = %q, want it to name the artifact and %q", got.Detail, tt.want)
			}
		})
	}
}

// TestDepthNamesEveryUnattributedArtifact: one finding answers for the
// release, and it tells its artifacts apart.
func TestDepthNamesEveryUnattributedArtifact(t *testing.T) {
	t.Parallel()

	f := deepForge()
	f.assetBytes["widget@v1.0.0"]["checksums.txt"] = "" +
		subjectDigest + "  gadget-v1.0.0.tar.gz\n" + subjectDigest + "  widget-v1.0.0.tar.gz\n"
	f.assetBytes["widget@v1.0.0"]["evidence-manifest.json"] = pinningManifest(
		manifestEntry("somewhere-else.tar.gz", "build-subject", "oci-image", "linux-amd64"),
	)

	const unattributed = ": the evidence manifest attributes it to no class" +
		" — held to the whole declared set (base-images)"

	want := "gadget-v1.0.0.tar.gz" + unattributed + "; widget-v1.0.0.tar.gz" + unattributed

	found := findingsFor(runDeepDemand(t, f, &fakeDeep{}, enrichedDeepPolicy(t)).rep, "manifest:attribution")
	if len(found) != 1 || found[0].Detail != want {
		t.Fatalf("findings = %+v, want one saying %q", found, want)
	}
}

func TestDepthSelfAttesting(t *testing.T) {
	t.Parallel()

	t.Run("the self-attesting topology pins both roots to the tag", func(t *testing.T) {
		t.Parallel()

		f := deepForge()
		f.tagCommits = map[string]string{"v1.0.0": tagSHA40}
		// No machinery hop exists to read: the publish-workflow files
		// disappear and the walk must not miss them.
		f.files = map[string]string{}

		deep := &fakeDeep{}

		full, err := assert.NewFullDepth(deep, f,
			placeholder.Repository{},
			placeholdertest.Repository(t, "{owner}/{repo}/.github/workflows/release.yml"))
		if err != nil {
			t.Fatal(err)
		}

		pol := loadTestPolicy(t)

		rep, rerr := assert.Evidence(t.Context(), pol, orgPop(t, f, nil), f, &fakeAttestor{},
			report.NewJournal(), nil, full,
			func(string, ...any) {})
		if rerr != nil {
			t.Fatal(rerr)
		}

		if rep.Verdict() != report.VerdictPass {
			t.Fatalf("verdict = %s, findings: %+v", rep.Verdict(), rep.Findings())
		}

		want := verify.Pins{Machinery: tagSHA40, Signer: tagSHA40}
		if len(deep.releasePins) != 1 || deep.releasePins[0] != want {
			t.Fatalf("release pins = %+v, want %+v — self-attesting pins are the tag's own commit",
				deep.releasePins, want)
		}

		// The policy declared no verdict: the deep verdict half
		// skips, so the engine's VSA leg is never reached.
		if len(deep.vsaPins) != 0 {
			t.Fatalf("vsa pins = %+v — the deep verdict half must skip when no trust.verdict is declared",
				deep.vsaPins)
		}
	})

	// The release workflow is the declaration pins derive from
	// (stele#448): with none declared and no template, there is
	// nothing to derive them from.
	t.Run("no release workflow and no template refuses pin derivation", func(t *testing.T) {
		t.Parallel()

		f := deepForge()

		full, err := assert.NewFullDepth(&fakeDeep{}, f,
			placeholder.Repository{},
			placeholdertest.Repository(t, "acme/signer/.github/workflows/sign.yml"))
		if err != nil {
			t.Fatal(err)
		}

		pol := loadTestPolicy(t)
		pol.Evidence.Publish = nil

		rep, rerr := assert.Evidence(t.Context(), pol, orgPop(t, f, nil), f, &fakeAttestor{},
			report.NewJournal(), nil, full,
			func(string, ...any) {})
		if rerr != nil {
			t.Fatal(rerr)
		}

		if rep.Verdict() != report.VerdictFail {
			t.Fatalf("verdict = %s — underivable pins must red, not pass silently", rep.Verdict())
		}
	})
}

// TestDepthFullPlan pins the join the per-inventory decision rests on
// (stele#158): the walk hands the verify engine the release's
// SBOM assets AND, among them, the documents its classes' planned
// obligations claim. The denominator is
// derived where the class list meets the policy — a caller restating
// it would be the second source of truth .github#544 was filed about.
func TestDepthFullPlan(t *testing.T) {
	t.Parallel()

	planned, err := loadPolicy(strings.Replace(testPolicyJSON,
		`"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]},`,
		`"oci-image": {"bundles": ["attestations-image.intoto.jsonl"],`+
			`"assetPrefixes": [{"prefix": "sbom-image-", "planned": true}]},`, 1))
	if err != nil {
		t.Fatalf("policy: %v", err)
	}

	f := deepForge()
	f.assets["widget@v1.0.0"] = append(f.assets["widget@v1.0.0"], "sbom-image-widget-1.0.0.spdx.json")
	f.assetBytes["widget@v1.0.0"]["checksums.txt"] += strings.Repeat("f", 64) +
		"  sbom-image-widget-1.0.0.spdx.json\n"

	deep := &fakeDeep{}

	rep := runDeepWalkPolicy(t, f, deep, planned)
	if rep.Verdict() != report.VerdictPass {
		t.Fatalf("verdict = %s, findings: %+v", rep.Verdict(), rep.Findings())
	}

	if len(deep.sboms) != 1 {
		t.Fatalf("release leg called %d time(s), want once", len(deep.sboms))
	}

	got := deep.sboms[0]
	if len(got.Assets) != 2 {
		t.Errorf("assets = %+v, want both SBOM documents as decision candidates", got.Assets)
	}

	if len(got.Planned) != 1 || got.Planned[0].Name != "sbom-image-widget-1.0.0.spdx.json" {
		t.Errorf("planned = %+v, want the one document the class's planned obligation claims", got.Planned)
	}
}
