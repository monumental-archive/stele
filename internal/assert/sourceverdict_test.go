package assert_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/placeholder/placeholdertest"
	"github.com/monumental-archive/stele/internal/report"
)

// The source-verdict obligation (stele#391): a release whose repository
// signs its tags owes the asset the policy names; presence asks that it
// exists, full depth that it verifies.

const sourceAsset = "source-verdict.json"

// sourcePolicyJSON is the evidence fixture policy owing source verdicts,
// beside a tags section with the given members added.
func sourcePolicyJSON(tags string) string {
	return strings.Replace(testPolicyJSON, `"evidence": {`,
		`"tags": {"tagPattern": "^v[0-9]", "taggerName": "mint[bot]",
    "identityPattern": "^https://github\\.com/acme/", "proofFloor": {"floor": "certificate-transparency"}`+tags+`},
  "evidence": {
    "sourceVerdictBundle": "`+sourceAsset+`",`, 1)
}

// sourcePolicy is the policy owing source verdicts over a repository
// that signs its tags.
func sourcePolicy(t *testing.T) *assert.Policy {
	t.Helper()

	return mustPolicy(t, sourcePolicyJSON(""))
}

// withSourceVerdict publishes the verdict asset on the fixture release.
func withSourceVerdict(f *fakeForge) *fakeForge {
	f.assets["widget@v1.0.0"] = append(f.assets["widget@v1.0.0"], sourceAsset)
	f.assetBytes["widget@v1.0.0"][sourceAsset] = `{"the": "envelope"}`

	return f
}

func TestEvidenceSourceVerdictPresence(t *testing.T) {
	t.Parallel()

	absent := []string{"widget@v1.0.0 " + sourceAsset + ": the source verdict for the tag is absent"}

	for _, tt := range []struct {
		name, policy string
		published    bool
		want         []string
	}{
		{name: "a release without the verdict fails by name", policy: sourcePolicyJSON(""), want: absent},
		{name: "a release with the verdict passes", policy: sourcePolicyJSON(""), published: true},
		{name: "a repository declared unsigned owes none", policy: sourcePolicyJSON(`, "unsigned": ["widget"]`)},
		{
			name: "another repository's declaration excuses nothing", policy: sourcePolicyJSON(`, "unsigned": ["gadget"]`),
			want: absent,
		},
		{name: "a policy that names no asset owes none", policy: testPolicyJSON},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := completeRelease()
			if tt.published {
				f = withSourceVerdict(f)
			}

			if got := said(runEvidenceWith(t, f, nil, tt.policy)); !slices.Equal(got, tt.want) {
				t.Fatalf("findings = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestEvidenceSourceVerdictDeep: full depth runs the verify engine's
// source-verdict read over the asset's bytes at the release's derived
// pins — the release decision's depth split, applied to this verdict.
func TestEvidenceSourceVerdictDeep(t *testing.T) {
	t.Parallel()

	t.Run("a present verdict is verified over its bytes at the derived pins", func(t *testing.T) {
		t.Parallel()

		deep := &fakeDeep{}

		rep := runDeepWalkPolicy(t, withSourceVerdict(deepForge()), deep, sourcePolicy(t))
		if rep.Verdict() != report.VerdictPass {
			t.Fatalf("verdict = %s, findings: %+v", rep.Verdict(), rep.Findings())
		}

		if len(deep.sourceEnvelopes) != 1 || deep.sourceEnvelopes[0] != `{"the": "envelope"}` {
			t.Fatalf("SourceVSA saw %q, want the asset's bytes once", deep.sourceEnvelopes)
		}

		if p := deep.sourcePins[0]; p.Machinery != machineryPin40 || p.Signer != signerPin40 {
			t.Errorf("pins = %+v, want the release's derived pins", p)
		}
	})

	t.Run("a verdict that does not verify fails by name", func(t *testing.T) {
		t.Parallel()

		deep := &fakeDeep{sourceErr: errors.New("verify: source verdict for v1.0.0: sourceRefs names another tag")}

		rep := runDeepWalkPolicy(t, withSourceVerdict(deepForge()), deep, sourcePolicy(t))
		if !hasFinding(rep, sourceAsset+":deep", "sourceRefs names another tag") {
			t.Fatalf("findings = %+v, want the deep refusal by name", rep.Findings())
		}
	})

	t.Run("an absent verdict is a presence finding and is never read", func(t *testing.T) {
		t.Parallel()

		deep := &fakeDeep{}

		rep := runDeepWalkPolicy(t, deepForge(), deep, sourcePolicy(t))
		if !hasFinding(rep, sourceAsset, "absent") || hasFinding(rep, sourceAsset+":deep", "") ||
			len(deep.sourceEnvelopes) != 0 {
			t.Fatalf("findings = %+v, reads %d — want presence alone", rep.Findings(), len(deep.sourceEnvelopes))
		}
	})

	t.Run("a verdict nobody owes is never read", func(t *testing.T) {
		t.Parallel()

		deep := &fakeDeep{}

		unsigned := mustPolicy(t, sourcePolicyJSON(`, "unsigned": ["widget"]`))

		rep := runDeepWalkPolicy(t, withSourceVerdict(deepForge()), deep, unsigned)
		if rep.Verdict() != report.VerdictPass || len(deep.sourceEnvelopes) != 0 {
			t.Fatalf("verdict %s, reads %d — a release that owes none is asked nothing",
				rep.Verdict(), len(deep.sourceEnvelopes))
		}
	})

	t.Run("an unreadable verdict asset is a deep finding", func(t *testing.T) {
		t.Parallel()

		f := withSourceVerdict(deepForge())
		f.assetErr = map[string]error{"widget@v1.0.0/" + sourceAsset: errors.New("asset vanished")}

		rep := runDeepWalkPolicy(t, f, &fakeDeep{}, sourcePolicy(t))
		if !hasFinding(rep, sourceAsset+":deep", "asset vanished") {
			t.Fatalf("findings = %+v, want the unreadable asset under the deep check", rep.Findings())
		}
	})

	t.Run("pins that cannot be derived are a deep finding", func(t *testing.T) {
		t.Parallel()

		f := withSourceVerdict(deepForge())
		f.fileAtErr = map[string]error{"widget:v1.0.0:.github/workflows/publish.yml": errors.New("tree torn")}

		rep := runDeepWalkPolicy(t, f, &fakeDeep{}, sourcePolicy(t))
		if !hasFinding(rep, sourceAsset+":deep", "tree torn") {
			t.Fatalf("findings = %+v, want the pin failure under the deep check", rep.Findings())
		}
	})
}

// TestEvidenceSourceVerdictBlind: a read the run could not make is
// never a finding about the release — the walk refuses, naming what it
// never got to see.
func TestEvidenceSourceVerdictBlind(t *testing.T) {
	t.Parallel()

	forbidden := fmt.Errorf("listing: %w", gh.ErrForbidden)

	tests := []struct {
		name  string
		shape func(f *fakeForge, d *fakeDeep)
		want  string
	}{
		{"the asset read is forbidden", func(f *fakeForge, _ *fakeDeep) {
			f.assetErr = map[string]error{"widget@v1.0.0/" + sourceAsset: forbidden}
		}, "deep source verdict check of widget@v1.0.0: the credential cannot read widget@v1.0.0's " + sourceAsset},
		{"the pins' read is forbidden, and the release check had none to make", func(f *fakeForge, _ *fakeDeep) {
			delete(f.assetBytes["widget@v1.0.0"], "checksums.txt")
			f.fileAtErr = map[string]error{"widget:v1.0.0:.github/workflows/publish.yml": forbidden}
		}, "deep source verdict check of widget@v1.0.0: the credential cannot read widget@v1.0.0's signing pins"},
		{"the engine's read is forbidden", func(_ *fakeForge, d *fakeDeep) {
			d.sourceErr = forbidden
		}, "deep source verdict check of widget@v1.0.0: the credential cannot read widget@v1.0.0's source verdict"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f, deep := withSourceVerdict(deepForge()), &fakeDeep{}
			tt.shape(f, deep)

			pol := sourcePolicy(t)

			full, err := assert.NewFullDepth(deep, f,
				placeholdertest.Repository(t, "acme/canon/.github/workflows/verify-release.yml"),
				placeholdertest.Repository(t, "acme/signer/.github/workflows/sign.yml"))
			if err != nil {
				t.Fatal(err)
			}

			_, err = assert.Evidence(t.Context(), pol, orgPop(t, f, nil), f, &fakeAttestor{},
				report.NewJournal(), nil, full, func(string, ...any) {})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Evidence = %v, want %q", err, tt.want)
			}
		})
	}
}

// TestSourceVerdictOwed is the one predicate's table (stele#468): every
// arm, with the reason a refusal carries.
func TestSourceVerdictOwed(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, policy string
		want         assert.SourceVerdictDuty
	}{
		{
			"no asset named", testPolicyJSON,
			assert.SourceVerdictDuty{Why: "the policy declares no evidence.sourceVerdictBundle"},
		},
		{
			"a repository declared unsigned", sourcePolicyJSON(`, "unsigned": ["widget"]`),
			assert.SourceVerdictDuty{Why: "tags.unsigned names widget, whose release tags carry no signature"},
		},
		{"a repository that signs its tags", sourcePolicyJSON(""), assert.SourceVerdictDuty{Owed: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			pol := mustPolicy(t, tt.policy)
			if got := assert.SourceVerdictOwed(pol.Evidence, pol.Tags, "widget"); got != tt.want {
				t.Fatalf("SourceVerdictOwed = %+v, want %+v", got, tt.want)
			}
		})
	}
}
