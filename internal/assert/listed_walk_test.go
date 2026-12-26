// The evidence walk under a policy that declares no evidence section:
// each release judged by what the forge lists, at both depths.

package assert_test

import (
	"context"
	"encoding/base64"
	"errors"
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
	storeErr error
	// listed is each release whose files were asked for.
	listed []string
}

func (f *publishingForge) ReleaseTags(context.Context, string, string) ([]string, error) {
	return f.tags, nil
}

func (f *publishingForge) ReleaseAssets(ctx context.Context, owner, repo, tag string) ([]gh.ReleaseAsset, error) {
	f.listed = append(f.listed, tag)

	return f.listingForge.ReleaseAssets(ctx, owner, repo, tag)
}

func (f *publishingForge) Attestations(_ context.Context, _, _, digest string) ([]jsonx.Raw, error) {
	holds := func(name string) bool { return named(name).SHA256 == digest }
	if f.storeErr != nil || !slices.ContainsFunc(f.attested, holds) {
		return nil, f.storeErr
	}

	return []jsonx.Raw{jsonx.Raw(`{}`)}, nil
}

// publishing is acme/widget with one release of two artifacts, each with
// an attestation in the store.
func publishing() *publishingForge {
	return &publishingForge{
		listingForge: listing(nil, "a.tar.gz", "b.tar.gz"),
		tags:         []string{"v1.0.0"}, attested: []string{"a.tar.gz", "b.tar.gz"},
	}
}

// listedRun is one audit of acme/widget under a policy with no evidence
// section.
type listedRun struct {
	forge  *publishingForge
	starts assert.ReleaseStarts
	// claims are build.artifacts entries.
	claims []string
	// deep is full depth's engine, nil for presence depth; verdict
	// declares trust.verdict, and signer is the provenance signer.
	deep    *fakeDeep
	verdict bool
	signer  string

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

	return assert.Evidence(t.Context(), pol, repoPop(t, "acme/widget"), r.forge, nil, report.NewJournal(), nil, full,
		func(format string, _ ...any) { r.said = append(r.said, format) })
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
		{name: "a file the build does not claim", run: listedRun{forge: withScript(), claims: []string{"*.tar.gz"}}},
		{
			name: "a claim that names no asset",
			run:  listedRun{forge: publishing(), claims: []string{"{repo}-*"}, deep: &fakeDeep{}},
			want: []string{"provenance: build.artifacts entry widget-* names no asset of acme/widget@v1.0.0"},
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
		subjects := make([]string, 0, len(names))
		for _, name := range names {
			subjects = append(subjects, `{"name": "renamed", "digest": {"sha256": "`+named(name).SHA256+`"}}`)
		}

		stmt := `{"subject": [` + strings.Join(subjects, ", ") + `], "predicateType": "https://slsa.dev/provenance/v1"}`

		return `{"dsseEnvelope": {"payload": "` + base64.StdEncoding.EncodeToString([]byte(stmt)) + `"}}`
	}

	for _, tt := range []struct{ name, proof, want string }{
		{name: "one bundle over both", proof: over("a.tar.gz", "b.tar.gz")},
		{name: "one a line", proof: over("a.tar.gz") + "\n" + over("b.tar.gz") + "\n"},
		{name: "a bundle over one alone", proof: over("a.tar.gz"), want: bare("b.tar.gz")},
		{
			name: "a bundle that holds no payload", proof: `{"dsseEnvelope": {}}`,
			want: bare("a.tar.gz", "b.tar.gz"),
		},
		{
			name: "a payload that is no statement", proof: `{"dsseEnvelope": {"payload": "!!"}}`,
			want: bare("a.tar.gz", "b.tar.gz"),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := &listedRun{forge: carrying(tt.proof), deep: &fakeDeep{}}

			rep, err := r.run(t)
			if err != nil {
				t.Fatal(err)
			}

			found := rep.Findings()
			if tt.want == "" && len(found) != 0 || tt.want != "" && (len(found) != 1 || found[0].Detail != tt.want) {
				t.Errorf("findings = %+v, want %q alone", found, tt.want)
			}

			if len(r.deep.released) != 1 || len(r.deep.released[0].Carried.Bundles) != strings.Count(tt.proof, "dsse") {
				t.Errorf("the engine was handed %+v, want every bundle the release carries", r.deep.released)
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
// start is not read, and the walk says once which reading it is.
func TestListedWalkJudgesFromTheStart(t *testing.T) {
	t.Parallel()

	r := &listedRun{forge: publishing(), starts: assert.ReleaseStarts{"widget": "v1.0.0"}}
	r.forge.tags = []string{"v2.0.0", "v1.0.0", "v0.9.0"}

	rep, err := r.run(t)
	if err != nil || !rep.Passed() {
		t.Fatalf("Evidence = %v, %v, want a pass", rep, err)
	}

	if !slices.Equal(r.forge.listed, []string{"v2.0.0", "v1.0.0"}) {
		t.Errorf("read %q, want the releases from the start alone", r.forge.listed)
	}

	const said = "assert: evidence: the policy declares no evidence section; each release is judged by %s"
	if reads(r.said, said) != 1 {
		t.Errorf("said %q, want which reading this is once", r.said)
	}
}
