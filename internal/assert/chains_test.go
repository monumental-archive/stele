// The chain audit's table (stele#94): the population rule, the
// declared-exception contract, the founded/unactivated boundary, and
// the one structural guarantee worth its own case — an opt-out can
// never excuse a founded chain that fails to verify.

package assert_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/population"
	"github.com/monumental-archive/stele/internal/report"
)

const chainsPolicyJSON = `{
  "schema": 10,
  "issuer": "https://token.example.com",
  "trust": {"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}},
  "evidence": {
    "sbomSuffix": ".spdx.json",
    "checksums": "checksums.txt",
    "umbrellaBundle": "attestations.intoto.jsonl",
    "manifestAsset": "evidence-manifest.json",
    "classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}
  },
  "chains": {
    "exceptions": [{"repo": "lab", "reason": "lab-first activation, tracked in acme#1"}]
  }
}`

func loadChainsPolicy(t *testing.T) *assert.Policy {
	t.Helper()

	p, err := loadPolicy(chainsPolicyJSON)
	if err != nil {
		t.Fatalf("policy: %v", err)
	}

	return p
}

// fakeChainVerifier scripts the verification seam per repo.
type fakeChainVerifier struct {
	links  map[string]int   // repo → links
	broken map[string]error // repo → refusal
	calls  []string
}

func (v *fakeChainVerifier) Verify(_ context.Context, _, repo string, b *policy.ProtectedBranch) (int, error) {
	v.calls = append(v.calls, repo+" "+b.Ref())

	if err := v.broken[repo]; err != nil {
		return 0, err
	}

	return v.links[repo], nil
}

const (
	notesRef       = "refs/notes/commits"
	stableNotesRef = "refs/notes/chain/stable"
	mainRef        = "refs/heads/main"
)

// oneRepo is the smallest listing a chains walk can cover.
func oneRepo() *fakeForge { return &fakeForge{repos: []string{"widget"}} }

// foundedLedger is a ledger of one note: the link that founds a chain.
func foundedLedger() []chain.Noted {
	return []chain.Noted{{Rev: linkedRev, Note: foundingLink}}
}

func runChains(
	t *testing.T, pol *assert.Policy, pop *population.Set, tags *fakeTags, cv *fakeChainVerifier,
) (*report.Report, error) {
	t.Helper()

	return assert.Chains(t.Context(), pol, pop, tags, cv, mainOnly,
		report.NewJournal(), func(string, ...any) {})
}

func TestChainsVerifiedPopulation(t *testing.T) {
	t.Parallel()

	forge := &fakeForge{repos: []string{"widget", "lab"}}
	tags := &fakeTags{notes: map[string][]chain.Noted{"widget": foundedLedger()}}
	cv := &fakeChainVerifier{links: map[string]int{"widget": 3}}

	rep, err := runChains(t, loadChainsPolicy(t), orgPop(t, forge, nil), tags, cv)
	if err != nil {
		t.Fatalf("Chains = %v", err)
	}

	// widget verifies; lab is unactivated but declared. PASS, with the
	// excuse visible in the document rather than silent.
	if rep.Verdict() != report.VerdictPass {
		t.Fatalf("verdict = %s, want PASS: %+v", rep.Verdict(), rep.Findings())
	}

	if len(cv.calls) != 1 || cv.calls[0] != "widget "+mainRef {
		t.Fatalf("verifier calls = %v, want the founded repo alone on the protected ref", cv.calls)
	}
}

// TestChainsStatesWhatItCovered: the report and the log both say what
// the walk verified, across every repository, and an excused repository
// says which declaration excuses it.
func TestChainsStatesWhatItCovered(t *testing.T) {
	t.Parallel()

	forge := &fakeForge{repos: []string{"widget", "gadget", "lab"}}
	tags := &fakeTags{notes: map[string][]chain.Noted{"widget": foundedLedger(), "gadget": foundedLedger()}}
	cv := &fakeChainVerifier{links: map[string]int{"widget": 3, "gadget": 4}}

	var logged []string

	rep, err := assert.Chains(t.Context(), loadChainsPolicy(t), orgPop(t, forge, nil), tags, cv, mainOnly,
		report.NewJournal(), func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) })
	if err != nil {
		t.Fatalf("Chains = %v", err)
	}

	assertFact(t, rep, "chainsVerified", "2")
	assertFact(t, rep, "links", "7")

	if rep.Target() != "assert chains" {
		t.Errorf("target = %q, want the verb's own name", rep.Target())
	}

	want := []string{
		"assert: chains: acme/widget " + mainRef + ": 3 link(s) verified",
		"assert: chains: acme/gadget " + mainRef + ": 4 link(s) verified",
	}
	if !slices.Equal(logged, want) {
		t.Errorf("log = %q, want %q", logged, want)
	}

	var doc strings.Builder
	if err := rep.Encode(&doc); err != nil {
		t.Fatalf("Encode = %v", err)
	}

	const origin = `"policy chains.exceptions: lab-first activation, tracked in acme#1"`
	if !strings.Contains(doc.String(), origin) {
		t.Errorf("report = %s, want the excuse's origin %s", doc.String(), origin)
	}
}

// TestChainsRefusesAPopulationOutsideItsTrack: a policy that puts every
// repository outside the source track leaves this walk nothing to judge,
// which is an error and never an empty report.
func TestChainsRefusesAPopulationOutsideItsTrack(t *testing.T) {
	t.Parallel()

	pop := orgPop(t, oneRepo(), &population.Declaration{Repositories: []population.Entry{
		{Repo: new("widget"), Tracks: &[]string{}, Reason: new("it bears no evidence")},
	}})

	rep, err := runChains(t, loadChainsPolicy(t), pop, &fakeTags{}, &fakeChainVerifier{})
	if err == nil || !strings.Contains(err.Error(), "outside the source track") || rep != nil {
		t.Fatalf("Chains = %v, %v, want the track contradiction", rep, err)
	}
}

func TestChainsUnactivatedWithoutExceptionIsRed(t *testing.T) {
	t.Parallel()

	forge := &fakeForge{repos: []string{"widget", "gadget"}}
	tags := &fakeTags{notes: map[string][]chain.Noted{"widget": foundedLedger()}}
	cv := &fakeChainVerifier{links: map[string]int{"widget": 1}}

	rep, err := runChains(t, loadChainsPolicy(t), orgPop(t, forge, nil), tags, cv)
	if err != nil {
		t.Fatalf("Chains = %v", err)
	}

	if rep.Verdict() != report.VerdictFail {
		t.Fatalf("verdict = %s, want FAIL — an unactivated repo with no declared exception is a finding", rep.Verdict())
	}

	findings := rep.Findings()
	if len(findings) != 1 || findings[0].Subject != "acme/gadget" || findings[0].Assertion != "unactivated" {
		t.Fatalf("findings = %+v, want the unactivated finding on acme/gadget", findings)
	}
}

func TestChainsOptOutCannotExcuseABrokenChain(t *testing.T) {
	t.Parallel()

	// lab HAS founded a chain — and it fails to verify. The declared
	// opt-out matches the subject but carries the unactivated
	// assertion alone, so the defect stays red and the excuse goes
	// stale, both visible.
	forge := &fakeForge{repos: []string{"lab"}}
	tags := &fakeTags{notes: map[string][]chain.Noted{"lab": foundedLedger()}}
	cv := &fakeChainVerifier{broken: map[string]error{"lab": errors.New("link 2: signature refused")}}

	rep, err := runChains(t, loadChainsPolicy(t), orgPop(t, forge, nil), tags, cv)
	if err != nil {
		t.Fatalf("Chains = %v", err)
	}

	if rep.Verdict() != report.VerdictFail {
		t.Fatalf("verdict = %s, want FAIL — an opt-out excuses absence, never a defect", rep.Verdict())
	}

	findings := rep.Findings()
	if len(findings) != 1 || findings[0].Assertion != "chains" ||
		findings[0].Detail != mainRef+": link 2: signature refused" {
		t.Fatalf("findings = %+v, want the chain defect carried through", findings)
	}
}

func TestChainsScaffoldingNotesAreNotAFoundedChain(t *testing.T) {
	t.Parallel()

	// Notes exist but none is link-shaped: unactivated, and the
	// engine is never asked to walk what is not there.
	forge := &fakeForge{repos: []string{"gadget"}}
	tags := &fakeTags{notes: map[string][]chain.Noted{
		"gadget": {{Rev: linkedRev, Note: []byte(`{"scaffold": true}`)}},
	}}
	cv := &fakeChainVerifier{}

	rep, err := runChains(t, loadChainsPolicy(t), orgPop(t, forge, nil), tags, cv)
	if err != nil {
		t.Fatalf("Chains = %v", err)
	}

	if rep.Verdict() != report.VerdictFail {
		t.Fatalf("verdict = %s, want FAIL", rep.Verdict())
	}

	if len(cv.calls) != 0 {
		t.Fatalf("verifier calls = %v, want none — absence is judged before the engine", cv.calls)
	}
}

func TestChainsZeroPopulationCannotJudge(t *testing.T) {
	t.Parallel()

	// The 2026-08-17 outage shape: the listing answers, and answers
	// nothing. Refusing to judge is the only honest verdict.
	forge := &fakeForge{repos: nil}

	rep, err := runChains(t, loadChainsPolicy(t), orgPop(t, forge, nil), &fakeTags{},
		&fakeChainVerifier{})
	if err != nil {
		t.Fatalf("Chains = %v", err)
	}

	if rep.Verdict() != report.VerdictCannotJudge {
		t.Fatalf("verdict = %s, want CANNOT_JUDGE over an empty listing", rep.Verdict())
	}
}

func TestChainsRefusals(t *testing.T) {
	t.Parallel()

	pol := loadChainsPolicy(t)

	noSection, err := loadPolicy(strings.Replace(chainsPolicyJSON,
		`"chains": {
    "exceptions": [{"repo": "lab", "reason": "lab-first activation, tracked in acme#1"}]
  }`, `"chains": {"exceptions": []}`, 1))
	if err != nil {
		t.Fatalf("policy: %v", err)
	}

	noSection.Chains = nil

	for _, tc := range []struct {
		name     string
		pol      *assert.Policy
		branches []policy.ProtectedBranch
		want     string
	}{
		{name: "no chains section", pol: noSection, branches: mainOnly, want: "no chains section"},
		{name: "no protected branches", pol: pol, want: "protected branch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, rerr := assert.Chains(t.Context(), tc.pol, orgPop(t, oneRepo(), nil),
				&fakeTags{}, &fakeChainVerifier{}, tc.branches, report.NewJournal(), func(string, ...any) {})
			if rerr == nil || !strings.Contains(rerr.Error(), tc.want) {
				t.Fatalf("Chains = %v, want a refusal naming %q", rerr, tc.want)
			}
		})
	}
}

func TestChainsNotesTearRefusesTheWalk(t *testing.T) {
	t.Parallel()

	tags := &fakeTags{torn: map[string]error{"ChainNotes": errTorn}}

	_, err := assert.Chains(t.Context(), loadChainsPolicy(t), orgPop(t, oneRepo(), nil),
		tags, &fakeChainVerifier{}, mainOnly, report.NewJournal(), func(string, ...any) {})
	if err == nil || !errors.Is(err, errTorn) {
		t.Fatalf("Chains = %v, want the tear carried out — partial sight is never a verdict", err)
	}
}

// TestChainsJudgesEachBranchByItsOwnLedger: every protected branch
// founds its own chain in its own ledger, so each is judged by itself —
// one branch's founding says nothing about another's.
func TestChainsJudgesEachBranchByItsOwnLedger(t *testing.T) {
	t.Parallel()

	const (
		unfounded = ": no chain founded — an unactivated repository is silent by construction, not clean (#266)"
		malformed = ": the note on " + unlinkedRev + ": chain: version 2 is not 3" +
			" — earlier formats were retired whole with their ledgers"
	)

	bad := []chain.Noted{{Rev: unlinkedRev, Note: []byte(`{"version": 2}`)}}

	for _, tt := range []struct {
		name         string
		main, stable []chain.Noted
		calls        []string
		want         []report.Finding
	}{
		{
			name: "both founded", main: foundedLedger(), stable: foundedLedger(),
			calls: []string{"widget " + mainRef, "widget refs/heads/stable"},
		},
		{
			name: "the second branch has not founded its chain", main: foundedLedger(),
			calls: []string{"widget " + mainRef},
			want:  []report.Finding{{Subject: "acme/widget", Assertion: "unactivated", Detail: "refs/heads/stable" + unfounded}},
		},
		{
			// The ledger claims a chain, so this is that chain's defect and
			// never the absence an exception may excuse.
			name: "the second branch's ledger holds a malformed link", main: foundedLedger(), stable: bad,
			calls: []string{"widget " + mainRef},
			want:  []report.Finding{{Subject: "acme/widget", Assertion: "chains", Detail: "refs/heads/stable" + malformed}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tags := &fakeTags{notes: map[string][]chain.Noted{"widget": tt.main}}
			if tt.stable != nil {
				tags.stable = map[string][]chain.Noted{"widget": tt.stable}
			}

			cv := &fakeChainVerifier{links: map[string]int{"widget": 1}}

			rep, err := assert.Chains(t.Context(), loadChainsPolicy(t), orgPop(t, oneRepo(), nil), tags, cv, withStable,
				report.NewJournal(), func(string, ...any) {})
			if err != nil {
				t.Fatalf("Chains = %v", err)
			}

			if !slices.Equal(cv.calls, tt.calls) {
				t.Errorf("verifier calls = %v, want %v", cv.calls, tt.calls)
			}

			if !slices.Equal(rep.Findings(), tt.want) {
				t.Errorf("findings = %+v, want %+v", rep.Findings(), tt.want)
			}
		})
	}
}

func TestChainsPolicyValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		section string
		want    string
	}{
		{
			name: "empty repo", section: `{"exceptions": [{"repo": "", "reason": "r"}]}`,
			want: "repo is absent or empty",
		},
		{
			name: "missing reason", section: `{"exceptions": [{"repo": "lab", "reason": ""}]}`,
			want: "reason is absent or empty",
		},
		{
			name:    "duplicate repo",
			section: `{"exceptions": [{"repo": "lab", "reason": "a"}, {"repo": "lab", "reason": "b"}]}`,
			want:    "twice",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			doc := strings.Replace(chainsPolicyJSON,
				`{
    "exceptions": [{"repo": "lab", "reason": "lab-first activation, tracked in acme#1"}]
  }`, tc.section, 1)

			_, err := loadPolicy(doc)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load = %v, want a refusal naming %q", err, tc.want)
			}
		})
	}
}
