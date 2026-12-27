// What the evidence walk says and what it goes on to: the report's own
// words, the log's, and every judgment that must still be made after
// one before it went wrong.

package assert_test

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/report"
)

const (
	secondDigest = "6666666666666666666666666666666666666666666666666666666666666666"
	cratesBundle = "attestations-crates.intoto.jsonl"
	noVerdict    = "no verification summary in the attestation store for sha256:"
)

// bundleOver is one bundle line covering the digests.
func bundleOver(digests ...string) string {
	subjects := make([]string, 0, len(digests))
	for _, d := range digests {
		subjects = append(subjects, `{"name": "app", "digest": {"sha256": "`+d+`"}}`)
	}

	stmt := `{"predicateType": "https://example.com/provenance/v1", "subject": [` + strings.Join(subjects, ", ") + `]}`

	return `{"dsseEnvelope": {"payload": "` + base64.StdEncoding.EncodeToString([]byte(stmt)) + `"}}`
}

// said is a report's findings, each as its subject, assertion and detail.
func said(rep *report.Report) []string {
	var out []string
	for _, f := range rep.Findings() {
		out = append(out, f.Subject+" "+f.Assertion+": "+f.Detail)
	}

	return out
}

// twoClasses is a release of two classes shipping both their bundles.
func twoClasses() *fakeForge {
	f := completeRelease()
	f.assetBytes["widget@v1.0.0"]["evidence-manifest.json"] = manifestAsset("oci-image", "rust-crate")
	f.assets["widget@v1.0.0"] = append(f.assets["widget@v1.0.0"], cratesBundle)
	f.assetBytes["widget@v1.0.0"][cratesBundle] = bundleOver(subjectDigest)

	return f
}

// TestEvidenceNamesEveryDefect: one defect does not end the judging of
// what stands after it, and each is said once, in full.
func TestEvidenceNamesEveryDefect(t *testing.T) {
	t.Parallel()

	const widget = "widget@v1.0.0 "

	missing := func(digest string) string { return widget + "vsa:" + digest[:12] + ": " + noVerdict + digest }

	for _, tc := range []struct {
		name  string
		forge func() *fakeForge
		want  []string
	}{
		{
			name: "a release that ships nothing it owes",
			forge: func() *fakeForge {
				f := completeRelease()
				f.assetBytes["widget@v1.0.0"]["evidence-manifest.json"] = manifestAsset("pgrx-extension")
				f.assets["widget@v1.0.0"] = []string{"evidence-manifest.json"}

				return f
			},
			want: []string{
				widget + "sbom: no asset carries the SBOM suffix .spdx.json",
				widget + "checksums.txt: the checksum manifest is absent",
				widget + "attestations-extimg-pg: no asset carries the required prefix",
				widget + "attestations-extensions.intoto.jsonl: the class bundle is absent",
			},
		},
		{
			name: "a class the policy does not define, before one it does",
			forge: func() *fakeForge {
				f := completeRelease()
				f.assetBytes["widget@v1.0.0"]["evidence-manifest.json"] = manifestAsset("mystery", "pgrx-extension")

				return f
			},
			want: []string{
				widget + "class:mystery: the contract names a class the policy does not define",
				widget + "attestations-extimg-pg: no asset carries the required prefix",
				widget + "attestations-extensions.intoto.jsonl: the class bundle is absent",
			},
		},
		{
			name: "an umbrella does not stand for two bundles",
			forge: func() *fakeForge {
				f := twoClasses()
				f.assets["widget@v1.0.0"] = []string{
					"evidence-manifest.json", "app.spdx.json", "checksums.txt", "attestations.intoto.jsonl",
				}

				return f
			},
			want: []string{
				widget + "attestations-image.intoto.jsonl: the class bundle is absent",
				widget + cratesBundle + ": the class bundle is absent",
			},
		},
		{
			name: "an umbrella's subjects owe a verdict",
			forge: func() *fakeForge {
				f := completeRelease()
				f.assets["widget@v1.0.0"] = []string{
					"evidence-manifest.json", "app.spdx.json", "checksums.txt", "attestations.intoto.jsonl",
				}
				f.assetBytes["widget@v1.0.0"]["attestations.intoto.jsonl"] = bundleOver(subjectDigest)
				f.store = nil

				return f
			},
			want: []string{missing(subjectDigest)},
		},
		{
			name: "a bundle that cannot be downloaded, before one that can",
			forge: func() *fakeForge {
				f := twoClasses()
				f.assetErr = map[string]error{"widget@v1.0.0/attestations-image.intoto.jsonl": errTorn}
				f.store = nil

				return f
			},
			want: []string{
				widget + "attestations-image.intoto.jsonl:unreadable: " + errTorn.Error(), missing(subjectDigest),
			},
		},
		{
			name: "a bundle that says nothing, before one that does",
			forge: func() *fakeForge {
				f := twoClasses()
				f.assetBytes["widget@v1.0.0"]["attestations-image.intoto.jsonl"] = "\n"
				f.store = nil

				return f
			},
			want: []string{
				widget + "attestations-image.intoto.jsonl:unreadable: the bundle asset is empty", missing(subjectDigest),
			},
		},
		{
			name: "a subject two bundles cover, before one only the second does",
			forge: func() *fakeForge {
				f := twoClasses()
				f.assetBytes["widget@v1.0.0"][cratesBundle] = bundleOver(subjectDigest, secondDigest)
				f.store = nil

				return f
			},
			want: []string{missing(subjectDigest), missing(secondDigest)},
		},
		{
			name: "a stored predicate that sorts after the verdict's",
			forge: func() *fakeForge {
				f := completeRelease()
				f.store = map[string][]string{subjectDigest: {bundleJSONL("https://slsa.dev/verification_summary/v2")}}

				return f
			},
			want: []string{missing(subjectDigest)},
		},
		{
			name: "a verdict stored after documents that are none",
			forge: func() *fakeForge {
				f := completeRelease()
				f.store = map[string][]string{subjectDigest: {
					`not json`, `{"noEnvelope": true}`, `{"dsseEnvelope": {"payload": "!!"}}`,
					bundleJSONL("https://example.com/other/v1"), bundleJSONL(vsaType),
				}}

				return f
			},
		},
		{
			name: "a release that lacks its SBOM, after one that lacks nothing",
			forge: func() *fakeForge {
				f := completeRelease()
				f.tags["widget"] = []string{"v1.0.0", "v2.0.0"}
				f.assets["widget@v2.0.0"] = drop(f.assets["widget@v1.0.0"], "app.spdx.json")
				f.assetBytes["widget@v2.0.0"] = f.assetBytes["widget@v1.0.0"]

				return f
			},
			want: []string{"widget@v2.0.0 sbom: no asset carries the SBOM suffix .spdx.json"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := said(runEvidence(t, tc.forge(), nil)); !slices.Equal(got, tc.want) {
				t.Errorf("findings =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}

// TestEvidenceAsksRunHistoryOfABareReleaseAlone: only a release whose
// own subjects lack a verdict is asked whether its publishing failed,
// whatever its neighbours lack.
func TestEvidenceAsksRunHistoryOfABareReleaseAlone(t *testing.T) {
	t.Parallel()

	f := completeRelease()
	f.tags["widget"] = []string{"v2.0.0", "v1.0.0", "v3.0.0"}

	for _, tag := range []string{"v2.0.0", "v3.0.0"} {
		f.assets["widget@"+tag] = f.assets["widget@v1.0.0"]
		f.assetBytes["widget@"+tag] = f.assetBytes["widget@v1.0.0"]
	}

	f.assetBytes["widget@v2.0.0"] = map[string]string{
		"evidence-manifest.json":          manifestAsset("oci-image"),
		"attestations-image.intoto.jsonl": bundleOver(secondDigest),
	}
	f.failedRuns = map[string][]string{"widget@v2.0.0": {"publish"}}

	rep := runEvidence(t, f, nil)
	if rep.Verdict() != report.VerdictPass {
		t.Fatalf("verdict = %s: %v", rep.Verdict(), said(rep))
	}

	if !slices.Equal(f.runReads, []string{"widget@v2.0.0"}) {
		t.Errorf("run history was asked of %v, want the bare release alone", f.runReads)
	}

	const burned = `"origin":"burned release: the publish run failed on v2.0.0 (#378)"`
	if doc := encoded(t, rep); !strings.Contains(doc, burned) {
		t.Errorf("the report does not say what burned the release:\n%s", doc)
	}
}

// TestEvidenceReportStatesItsCoverage: the report names the walk and
// what it counted. A release before its repository's start is no part of
// either.
func TestEvidenceReportStatesItsCoverage(t *testing.T) {
	t.Parallel()

	f := completeRelease()
	f.tags["widget"] = append(f.tags["widget"], "v0.0.1", "v0.0.2")

	doc := encoded(t, runEvidenceWith(t, f, nil, startingAt("v1.0.0")))

	for _, want := range []string{
		`"target":"assert evidence"`,
		`"population":{"size":1,"source":"listing",` +
			`"detail":"releases from each repository's start, rolling images and base pins"}`,
		`"facts":[{"name":"releasesChecked","value":"1"},{"name":"coverage","value":"exact"},` +
			`{"name":"subjects","value":"manifest"}]`,
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("the report lacks %s:\n%s", want, doc)
		}
	}
}

// startingAt is the fixture policy with widget's first judged release
// declared.
func startingAt(tag string) string {
	return strings.Replace(testPolicyJSON, `"evidence": {`, `"releasesFrom": {"widget": "`+tag+`"}, "evidence": {`, 1)
}

// selectingVersions is a policy document with a tags section added,
// whose pattern selects version tags alone.
func selectingVersions(doc string) string {
	return strings.Replace(doc, `"evidence": {`, `"tags": {"tagPattern": "^v[0-9]", "taggerName": "mint[bot]",
    "identityPattern": "^https://github\\.com/acme/", "proofFloor": {"floor": "certificate-transparency"}},
  "evidence": {`, 1)
}

// logged collects a walk's progress lines about releases outside the
// pattern.
type logged struct{ outside []string }

func (l *logged) logf(format string, args ...any) {
	if line := fmt.Sprintf(format, args...); strings.Contains(line, "outside tags.tagPattern") {
		l.outside = append(l.outside, line)
	}
}

// TestEvidenceOutsideThePattern (stele#677): a published release whose
// tag is no release tag is never read and yields nothing but its count,
// and the same release under a policy that declares no pattern yields
// its finding.
func TestEvidenceOutsideThePattern(t *testing.T) {
	t.Parallel()

	const pkg = "widget@pkg-v1.0.0"

	for _, tt := range []struct {
		name, policy string
		published    []string
		reads        int
		want, log    []string
	}{
		{
			name: "outside it", policy: selectingVersions(testPolicyJSON),
			published: []string{"pkg-v1.0.0", "v1.0.0"},
			log:       []string{"assert: evidence: widget: 1 published release(s) outside tags.tagPattern, not judged"},
		},
		{
			name: "none outside it", policy: selectingVersions(testPolicyJSON),
			published: []string{"v1.0.0"},
			log:       []string{"assert: evidence: widget: 0 published release(s) outside tags.tagPattern, not judged"},
		},
		{
			name: "no pattern declared", policy: testPolicyJSON,
			published: []string{"pkg-v1.0.0", "v1.0.0"}, reads: 1,
			want: []string{
				pkg + " evidence-manifest.json: the evidence manifest is absent — nothing says what this release shipped",
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := completeRelease()
			f.tags["widget"] = tt.published
			f.assets[pkg] = []string{"pkg-v1.0.0.tar.gz"}

			var log logged

			rep, err := assert.Evidence(t.Context(), mustPolicy(t, tt.policy), orgPop(t, f, nil), f, &fakeAttestor{},
				report.NewJournal(), nil, nil, log.logf)
			if err != nil {
				t.Fatalf("Evidence = %v", err)
			}

			if got := said(rep); !slices.Equal(got, tt.want) {
				t.Errorf("findings = %q, want %q", got, tt.want)
			}

			if got := reads(f.listReads, pkg); got != tt.reads {
				t.Errorf("the release's assets were listed %d times, want %d", got, tt.reads)
			}

			if !slices.Equal(log.outside, tt.log) {
				t.Errorf("logged %q, want %q", log.outside, tt.log)
			}
		})
	}
}

// TestEvidenceBeforeTheStart (stele#677): a release before its
// repository's start is never read and yields nothing, and the same
// release under a policy that declares no start yields its finding.
func TestEvidenceBeforeTheStart(t *testing.T) {
	t.Parallel()

	const (
		old  = "widget@v0.9.0"
		none = "evidence-manifest.json: the evidence manifest is absent — nothing says what this release shipped"
	)

	for _, tt := range []struct {
		name, policy string
		reads        int
		want         []string
	}{
		{"a start after it", startingAt("v1.0.0"), 0, nil},
		{"a start at it", startingAt("v0.9.0"), 1, []string{old + " " + none}},
		{"no start declared", testPolicyJSON, 1, []string{old + " " + none}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := completeRelease()
			f.tags["widget"] = []string{"v0.9.0", "v1.0.0"}
			f.assets[old] = []string{"widget-v0.9.0.tar.gz"}

			rep := runEvidenceWith(t, f, nil, tt.policy)
			if got := said(rep); !slices.Equal(got, tt.want) {
				t.Errorf("findings = %q, want %q", got, tt.want)
			}

			if got := reads(f.listReads, old); got != tt.reads {
				t.Errorf("the release's assets were listed %d times, want %d", got, tt.reads)
			}

			// The listing is in no promised order, so an excluded release
			// never ends the walk over the ones after it.
			if got := reads(f.listReads, "widget@v1.0.0"); got != 1 {
				t.Errorf("the judged release's assets were listed %d times, want 1", got)
			}

			if strings.Contains(encoded(t, rep), old) != (tt.reads == 1) {
				t.Errorf("the report names the release exactly when it is judged:\n%s", encoded(t, rep))
			}
		})
	}
}

// TestEvidenceLogsWhatItJudged: how many releases a declared pattern
// left out, each release, and why a declared source verdict is not owed.
// A policy that declares none is not told so of every release.
func TestEvidenceLogsWhatItJudged(t *testing.T) {
	t.Parallel()

	const judged = "assert: evidence: widget@v1.0.0"

	for _, tc := range []struct {
		name, policy string
		want         []string
	}{
		{"no source verdict declared", testPolicyJSON, []string{judged}},
		{"a repository declared unsigned", sourcePolicyJSON(`, "unsigned": ["widget"]`), []string{
			"assert: evidence: widget: 0 published release(s) outside tags.tagPattern, not judged",
			judged,
			"assert: evidence: widget@v1.0.0 owes no source verdict — tags.unsigned names widget, whose release" +
				" tags carry no signature",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var logged []string

			pol, f := mustPolicy(t, tc.policy), completeRelease()

			_, err := assert.Evidence(t.Context(), pol, orgPop(t, f, nil), f, &fakeAttestor{},
				report.NewJournal(), nil, nil,
				func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) })
			if err != nil {
				t.Fatal(err)
			}

			if !slices.Equal(logged, tc.want) {
				t.Errorf("logged %q, want %q", logged, tc.want)
			}
		})
	}
}
