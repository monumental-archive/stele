// The evidence walk under a policy that declares no evidence section:
// each release judged by what the forge lists, at both depths.

package assert_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/placeholder"
	"github.com/monumental-archive/stele/internal/placeholder/placeholdertest"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/verify"
)

// publishingForge is a listingForge whose repository publishes tags and
// whose attestation store holds something for each file attested.
type publishingForge struct {
	*listingForge

	tags     []string
	attested []string
	// predicate is what the store's statements claim, provenance where it
	// is empty.
	predicate string
	// names is the file whose digest the store's statements name, where
	// that is not the one they are stored under.
	names    string
	storeErr error
	// listed is each release whose files were asked for.
	listed []string
}

func (f *publishingForge) ReleaseTags(context.Context, string, string) ([]string, error) {
	return f.tags, nil
}

func (f *publishingForge) ReleaseAssets(ctx context.Context, owner, repo, tag string) ([]gh.ReleaseAsset, error) {
	f.listed = append(f.listed, repo+"@"+tag)

	return f.listingForge.ReleaseAssets(ctx, owner, repo, tag)
}

func (f *publishingForge) Attestations(_ context.Context, _, _, digest string) ([]jsonx.Raw, error) {
	holds := func(name string) bool { return named(name).SHA256 == digest }
	if f.storeErr != nil || !slices.ContainsFunc(f.attested, holds) {
		return nil, f.storeErr
	}

	predicate := f.predicate
	if predicate == "" {
		predicate = provenanceType
	}

	if f.names != "" {
		digest = named(f.names).SHA256
	}

	return []jsonx.Raw{jsonx.Raw(statementBundle(predicate, digest))}, nil
}

// The predicate of build provenance, and of the attestation the forge
// makes of every file of an immutable release, whoever built it.
const (
	provenanceType   = "https://slsa.dev/provenance/v1"
	forgeReleaseType = "https://in-toto.io/attestation/release/v0.2"
)

// statementBundle is a Sigstore bundle whose statement names these digests
// under this predicate, signed by nobody.
func statementBundle(predicate string, digests ...string) string {
	subjects := make([]string, 0, len(digests))
	for _, d := range digests {
		subjects = append(subjects, `{"name": "renamed", "digest": {"sha256": "`+d+`"}}`)
	}

	stmt := `{"_type": "https://in-toto.io/Statement/v1", "subject": [` + strings.Join(subjects, ", ") +
		`], "predicateType": "` + predicate + `", "predicate": {}}`

	return bundleHolding(base64.StdEncoding.EncodeToString([]byte(stmt)))
}

// bundleHolding is a Sigstore bundle with this payload in its envelope.
func bundleHolding(payload string) string {
	return `{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", ` +
		`"verificationMaterial": {"publicKey": {"hint": "nobody"}}, ` +
		`"dsseEnvelope": {"payloadType": "application/vnd.in-toto+json", "payload": "` + payload + `", ` +
		`"signatures": [{"sig": "AA=="}]}}`
}

// publishing is acme/widget with one release of two artifacts, each with
// an attestation in the store.
func publishing() *publishingForge {
	return &publishingForge{
		listingForge: listing(nil, "a.tar.gz", "b.tar.gz"),
		tags:         []string{"v1.0.0"}, attested: []string{"a.tar.gz", "b.tar.gz"},
	}
}

// listedRun is one audit of acme/widget, or of an organisation, under a
// policy with no evidence section.
type listedRun struct {
	forge *publishingForge
	// org are the organisation's repositories, none for acme/widget alone.
	org    []string
	starts assert.ReleaseStarts
	// claims are build.artifacts entries: nil is a policy with no build
	// section, and empty one whose build section names no artifacts.
	claims []string
	// deep is full depth's engine, nil for presence depth; verdict
	// declares trust.verdict, and signer is the provenance signer.
	deep    *fakeDeep
	verdict bool
	signer  string
	debt    string

	said []string
}

func (r *listedRun) run(t *testing.T) (*report.Report, error) {
	t.Helper()

	var full *assert.FullDepth

	if r.deep != nil {
		var verifier placeholder.Repository
		if r.verdict {
			verifier = placeholdertest.Repository(t, "{owner}/{repo}/.github/workflows/verify.yml")
		}

		signer := "{owner}/{repo}/.github/workflows/release.yml"
		if r.signer != "" {
			signer = r.signer
		}

		var err error

		full, err = assert.NewFullDepth(r.deep, &fakeForge{tagCommits: map[string]string{"v1.0.0": tagSHA40}},
			verifier, placeholdertest.Repository(t, signer))
		if err != nil {
			t.Fatal(err)
		}
	}

	pol := &assert.Policy{ReleasesFrom: r.starts}
	if r.claims != nil {
		pol.Build = claiming(t, r.claims...)
	}

	debts, err := report.ParseDebt([]byte(r.debt), "debt.txt")
	if err != nil {
		t.Fatal(err)
	}

	pop := repoPop(t, "acme/widget")
	if r.org != nil {
		pop = orgPop(t, &fakeForge{repos: r.org}, nil)
	}

	return assert.Evidence(
		t.Context(), pol, pop, r.forge, nil, report.NewJournal(debts...), nil, full,
		func(format string, args ...any) { r.said = append(r.said, fmt.Sprintf(format, args...)) },
	)
}

// TestEvidenceWalkJudgesAReleaseWithNoManifest: a release whose every
// artifact has provenance in the store passes at both depths, and full
// depth hands the engine what the forge lists.
func TestEvidenceWalkJudgesAReleaseWithNoManifest(t *testing.T) {
	t.Parallel()

	deep := &fakeDeep{}

	for name, r := range map[string]*listedRun{
		"presence": {forge: publishing()},
		"full":     {forge: publishing(), deep: deep},
	} {
		rep, err := r.run(t)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		doc := encoded(t, rep)
		for _, want := range []string{
			`"population":{"size":1,"source":"listing","detail":"releases from each repository's start"}`,
			`{"name":"coverage","value":"listed"},{"name":"subjects","value":"listing"}`,
		} {
			if rep.Verdict() != report.VerdictPass || !strings.Contains(doc, want) {
				t.Errorf("%s: %s, want a pass whose report holds %s:\n%s", name, rep.Verdict(), want, doc)
			}
		}
	}

	want := []verify.Subject{named("a.tar.gz"), named("b.tar.gz")}
	if len(deep.released) != 1 || deep.released[0].Commit != tagSHA40 ||
		!slices.Equal(deep.released[0].Contents.Subjects, want) ||
		deep.released[0].Contents.Coverage != verify.CoverageListed ||
		deep.releasePins[0] != (verify.Pins{Machinery: tagSHA40, Signer: tagSHA40}) {
		t.Errorf("the engine was handed %+v under %+v, want both artifacts, listed, at the tag's commit",
			deep.released, deep.releasePins)
	}

	if len(deep.judged) != 0 {
		t.Error("a verdict was asked for that no policy declares")
	}
}

// TestListedWalkFindings: what diverges, each finding whole.
func TestListedWalkFindings(t *testing.T) {
	t.Parallel()

	// The forge holds an installer the build never claimed.
	withScript := func() *publishingForge {
		f := publishing()
		f.listingForge = listing(nil, "a.tar.gz", "install.sh", "b.tar.gz")

		return f
	}
	forgeAttested := func() *publishingForge {
		f := publishing()
		f.predicate = forgeReleaseType

		return f
	}
	misfiled := func() *publishingForge {
		f := publishing()
		f.names = "a.tar.gz"

		return f
	}
	refused := func(change func(*fakeDeep)) *fakeDeep {
		d := &fakeDeep{}
		change(d)

		return d
	}

	for _, tt := range []struct {
		name string
		run  listedRun
		// want is each finding as `assertion: detail`.
		want []string
		// unasked is whether the engine is to be asked nothing at all.
		unasked bool
	}{
		{
			name: "an artifact with provenance nowhere", run: listedRun{forge: withScript()},
			want: []string{
				"provenance: no provenance is published for install.sh (sha256:" + named("install.sh").SHA256 + ")",
			},
		},
		{
			name: "every artifact with none is named",
			run:  listedRun{forge: &publishingForge{listingForge: listing(nil, "a", "b"), tags: []string{"v1.0.0"}}},
			want: []string{
				"provenance: no provenance is published for a (sha256:" + named("a").SHA256 +
					"); b (sha256:" + named("b").SHA256 + ")",
			},
		},
		{
			name: "artifacts only the forge attests", run: listedRun{forge: forgeAttested()},
			want: []string{
				"provenance: no provenance is published for a.tar.gz (sha256:" + named("a.tar.gz").SHA256 +
					"); b.tar.gz (sha256:" + named("b.tar.gz").SHA256 + ")",
			},
		},
		{
			name: "stored provenance over another digest", run: listedRun{forge: misfiled()},
			want: []string{
				"provenance: no provenance is published for b.tar.gz (sha256:" + named("b.tar.gz").SHA256 + ")",
			},
		},
		{name: "a file the build does not claim", run: listedRun{forge: withScript(), claims: []string{"*.tar.gz"}}},
		{
			name: "a claim that names no asset",
			run:  listedRun{forge: publishing(), claims: []string{"{repo}-*"}, deep: &fakeDeep{}},
			want: []string{"provenance: build.artifacts entry widget-* names no asset of acme/widget@v1.0.0"}, unasked: true,
		},
		{
			name: "a release the verifier refuses", run: listedRun{
				forge: publishing(),
				deep:  refused(func(d *fakeDeep) { d.releaseErr = errors.New("verify: a.tar.gz: refused") }),
			},
			want: []string{"deep: verify: a.tar.gz: refused"},
		},
		{
			name: "pins nothing declares",
			run: listedRun{
				forge: publishing(), deep: &fakeDeep{}, verdict: true, signer: "acme/signer/.github/workflows/sign.yml",
			},
			want: []string{"deep: no evidence.publish is declared and the signer identity is not templated — the release" +
				" workflow is undeclared, so the pins cannot be derived; the publisher's policy declares it"},
			unasked: true,
		},
		{name: "a verdict that verifies", run: listedRun{forge: publishing(), deep: &fakeDeep{}, verdict: true}},
		{
			name: "no verdict in the store", run: listedRun{
				forge: publishing(), verdict: true,
				deep: refused(func(d *fakeDeep) { d.vsaErr = errors.New("verify: a.tar.gz: no verdict") }),
			},
			want: []string{"vsa:deep: verify: a.tar.gz: no verdict"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rep, err := tt.run.run(t)
			if err != nil {
				t.Fatal(err)
			}

			var got []string
			for _, f := range rep.Findings() {
				got = append(got, f.Assertion+": "+f.Detail)
			}

			if tt.unasked && len(tt.run.deep.released)+len(tt.run.deep.judged) != 0 {
				t.Error("the engine was asked about a release with nothing to verify it by")
			}

			if !slices.Equal(got, tt.want) || rep.Passed() != (tt.want == nil) {
				t.Errorf("findings = %q (%s), want %q", got, rep.Verdict(), tt.want)
			}
		})
	}
}

// TestListedWalkReadsWhatTheReleaseCarries: a bundle among the release's
// files is provenance published for the artifacts its statement names, as
// one in the store is, and for no other. Full depth hands it on.
func TestListedWalkReadsWhatTheReleaseCarries(t *testing.T) {
	t.Parallel()

	// carrying is a release whose store holds nothing, and which carries
	// this file beside its two artifacts.
	carrying := func(content string) *publishingForge {
		return &publishingForge{
			listingForge: listing(map[string][]byte{"proof": []byte(content)}, "a.tar.gz", "b.tar.gz", "proof"),
			tags:         []string{"v1.0.0"},
		}
	}
	bare := func(names ...string) string {
		for i, name := range names {
			names[i] = name + " (sha256:" + named(name).SHA256 + ")"
		}

		return "no provenance is published for " + strings.Join(names, "; ")
	}
	over := func(names ...string) string {
		digests := make([]string, 0, len(names))
		for _, name := range names {
			digests = append(digests, named(name).SHA256)
		}

		return statementBundle(provenanceType, digests...)
	}

	for _, tt := range []struct {
		name, proof, want string
		// handed is how many bundles full depth gives the engine.
		handed int
		// stored are the files the store holds provenance for too.
		stored []string
	}{
		{
			name: "in both places", proof: over("a.tar.gz"), stored: []string{"a.tar.gz", "b.tar.gz"}, handed: 1,
		},
		{name: "one bundle over both", proof: over("a.tar.gz", "b.tar.gz"), handed: 1},
		{name: "one a line", proof: over("a.tar.gz") + "\n" + over("b.tar.gz") + "\n", handed: 2},
		{name: "a bundle over one alone", proof: over("a.tar.gz"), want: bare("b.tar.gz"), handed: 1},
		{
			name: "a bundle that signs a file", proof: `{"verificationMaterial": {}, "messageSignature": {}}`,
			want: bare("a.tar.gz", "b.tar.gz"),
		},
		{
			name:  "a bundle in no version there is",
			proof: strings.Replace(over("a.tar.gz", "b.tar.gz"), "bundle.v0.3", "bundle.v0", 1),
			want:  bare("a.tar.gz", "b.tar.gz"), handed: 1,
		},
		{
			name: "a statement with no predicate type", proof: bundleHolding("e30="),
			want: bare("a.tar.gz", "b.tar.gz"), handed: 1,
		},
		{
			name:  "a bundle of another predicate",
			proof: statementBundle(forgeReleaseType, named("a.tar.gz").SHA256, named("b.tar.gz").SHA256),
			want:  bare("a.tar.gz", "b.tar.gz"), handed: 1,
		},
		{
			name: "a payload that is no statement", proof: bundleHolding("AAAA"),
			want: bare("a.tar.gz", "b.tar.gz"), handed: 1,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := &listedRun{forge: carrying(tt.proof), deep: &fakeDeep{}}
			r.forge.attested = tt.stored

			rep, err := r.run(t)
			if err != nil {
				t.Fatal(err)
			}

			found := rep.Findings()
			if tt.want == "" && len(found) != 0 || tt.want != "" && (len(found) != 1 || found[0].Detail != tt.want) {
				t.Errorf("findings = %+v, want %q alone", found, tt.want)
			}

			if len(r.deep.released) != 1 || len(r.deep.released[0].Carried.Bundles) != tt.handed {
				t.Errorf("the engine was handed %+v, want %d carried bundle(s)", r.deep.released, tt.handed)
			}
		})
	}
}

// TestListedWalkAsksForTheDeclaredVerdict: the verdict is asked for over
// the subjects the release was judged by, and owes no class's names.
func TestListedWalkAsksForTheDeclaredVerdict(t *testing.T) {
	t.Parallel()

	r := &listedRun{forge: publishing(), deep: &fakeDeep{}, verdict: true, claims: []string{"b.*"}}
	if _, err := r.run(t); err != nil {
		t.Fatal(err)
	}

	d := r.deep
	if len(d.judged) != 1 || !slices.Equal(d.judged[0].Subjects, []verify.Subject{named("b.tar.gz")}) ||
		d.judged[0].Coverage != verify.CoverageListed || len(d.demands[0].ByArtifact) != 0 {
		t.Errorf("the verdict was asked for over %+v owing %+v, want b.tar.gz alone and nothing more", d.judged, d.demands)
	}
}

// TestListedWalkCannotJudgeWhatItCannotRead: a read this run could not
// make ends the walk, whatever the forge's reason, and is no finding.
func TestListedWalkCannotJudgeWhatItCannotRead(t *testing.T) {
	t.Parallel()

	torn := errors.New("the host served 3 byte(s) of the 9 the listing states")

	for _, tt := range []struct {
		name  string
		spoil func(r *listedRun)
		want  string
	}{
		{
			name:  "an asset",
			spoil: func(r *listedRun) { r.forge.headErr = map[string]error{"b.tar.gz": torn} },
			want: "assert: provenance of widget@v1.0.0: reading its published files: asset b.tar.gz of" +
				" acme/widget@v1.0.0 could not be read: " + torn.Error(),
		},
		{
			name:  "the store",
			spoil: func(r *listedRun) { r.forge.storeErr = torn },
			want:  "assert: provenance of widget@v1.0.0: reading its attestations in the store: " + torn.Error(),
		},
		{
			name:  "what the engine reads for the release",
			spoil: func(r *listedRun) { r.deep = &fakeDeep{releaseErr: gh.ErrThrottled} },
			want: "assert: deep release check of widget@v1.0.0: reading its release attestations: " +
				gh.ErrThrottled.Error(),
		},
		{
			name: "what the engine reads for the verdict",
			spoil: func(r *listedRun) {
				r.deep, r.verdict = &fakeDeep{vsaErr: gh.ErrThrottled}, true
			},
			want: "assert: deep verdict check of widget@v1.0.0: reading its verification summaries: " +
				gh.ErrThrottled.Error(),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := &listedRun{forge: publishing()}
			tt.spoil(r)

			if rep, err := r.run(t); rep != nil || err == nil || err.Error() != tt.want {
				t.Errorf("Evidence = %v, %v, want %q", rep, err, tt.want)
			}
		})
	}
}

// TestListedWalkJudgesFromTheStart: a release before its repository's
// start is not read.
func TestListedWalkJudgesFromTheStart(t *testing.T) {
	t.Parallel()

	r := &listedRun{forge: publishing(), starts: assert.ReleaseStarts{"widget": "v1.0.0"}}
	r.forge.tags = []string{"v2.0.0", "v1.0.0", "v0.9.0"}

	rep, err := r.run(t)
	if err != nil || !rep.Passed() {
		t.Fatalf("Evidence = %v, %v, want a pass", rep, err)
	}

	if !slices.Equal(r.forge.listed, []string{"widget@v2.0.0", "widget@v1.0.0"}) {
		t.Errorf("read %q, want the releases from the start alone", r.forge.listed)
	}
}

// TestListedWalkSaysWhoseListItJudges: the run says once whose list of a
// release's files it judges, then each release as it comes to it, and the
// report carries the same answer.
func TestListedWalkSaysWhoseListItJudges(t *testing.T) {
	t.Parallel()

	const opens = "assert: evidence: the policy declares no evidence section; each release is judged by "

	for _, tt := range []struct {
		name, by, subjects string
		claims             []string
	}{
		{name: "no build section", by: "what the forge lists", subjects: "listing"},
		{
			name: "a build section that names no artifacts", claims: []string{}, by: "what the forge lists",
			subjects: "listing",
		},
		{
			name: "a build section that names them", claims: []string{"*.tar.gz"}, subjects: "declared",
			by: "the artifacts build.artifacts names among what the forge lists",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := &listedRun{forge: publishing(), claims: tt.claims}

			rep, err := r.run(t)
			if err != nil {
				t.Fatal(err)
			}

			if want := []string{opens + tt.by, "assert: evidence: widget@v1.0.0"}; !slices.Equal(r.said, want) {
				t.Errorf("said %q, want %q", r.said, want)
			}

			want := `{"name":"subjects","value":"` + tt.subjects + `"}`
			if doc := encoded(t, rep); !strings.Contains(doc, want) {
				t.Errorf("the report lacks %s:\n%s", want, doc)
			}
		})
	}
}

// TestListedWalkJudgesEveryRepository: each repository's releases are
// judged, not the first one's alone.
func TestListedWalkJudgesEveryRepository(t *testing.T) {
	t.Parallel()

	r := &listedRun{forge: publishing(), org: []string{"gadget", "widget"}}

	rep, err := r.run(t)
	if err != nil || !rep.Passed() {
		t.Fatalf("Evidence = %v, %v, want a pass", rep, err)
	}

	if want := []string{"gadget@v1.0.0", "widget@v1.0.0"}; !slices.Equal(r.forge.listed, want) {
		t.Errorf("read %q, want %q", r.forge.listed, want)
	}
}

// TestListedWalkAsksNothingOfAReleaseWithNoArtifact: a release that lists
// no artifact owes nothing at either depth, whatever documents it holds,
// and the run says so once. One the policy claims files of owes them.
func TestListedWalkAsksNothingOfAReleaseWithNoArtifact(t *testing.T) {
	t.Parallel()

	for name, r := range map[string]*listedRun{
		"presence": {}, "full": {deep: &fakeDeep{}, verdict: true},
	} {
		r.forge = &publishingForge{
			listingForge: listing(map[string][]byte{"sbom.json": []byte(`{"spdxVersion": "SPDX-2.3"}`)}, "sbom.json"),
			tags:         []string{"v1.0.0"},
		}
		// A written-down defect is stale only once its check was made and
		// held.
		r.debt = "widget@v1.0.0(provenance)\nwidget@v1.0.0(deep)\nwidget@v1.0.0(vsa:deep)\n"

		rep, err := r.run(t)
		if err != nil || !rep.Passed() {
			t.Fatalf("%s: Evidence = %v, %v, want a pass", name, rep, err)
		}

		if doc := encoded(t, rep); strings.Contains(doc, "staleExceptions") {
			t.Errorf("%s: a check was recorded for a release that owes none:\n%s", name, doc)
		}

		if reads(r.said, "assert: evidence: widget@v1.0.0 lists no artifact; nothing is owed") != 1 {
			t.Errorf("%s: said %q, want once that nothing is owed", name, r.said)
		}

		if r.deep != nil && len(r.deep.released)+len(r.deep.judged) != 0 {
			t.Errorf("%s: the engine was asked about a release with no artifact", name)
		}
	}

	r := &listedRun{
		forge: &publishingForge{listingForge: listing(nil), tags: []string{"v1.0.0"}}, claims: []string{"*.tar.gz"},
	}

	rep, err := r.run(t)
	if err != nil {
		t.Fatal(err)
	}

	const want = "build.artifacts entry *.tar.gz names no asset of acme/widget@v1.0.0"
	if found := rep.Findings(); len(found) != 1 || found[0].Assertion != "provenance" || found[0].Detail != want {
		t.Errorf("findings = %+v, want %q alone", found, want)
	}
}
