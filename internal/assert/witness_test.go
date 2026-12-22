package assert_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/report"
)

// stableGenesis founds the second branch's chain.
const stableGenesis = "0000000000000000000000000000000000000007"

// twoLedgers scripts widget's one signed tag on a target main's ledger
// does not link and its genesis does not reach, beside a second branch
// whose ledger is founded at stableGenesis and links what is given.
// reaching says whether that genesis reaches the target.
func twoLedgers(target string, reaching bool, linked ...string) *fakeTags {
	f := conformantTags()
	f.objects[tagObjSHA].Target = target

	stable := []gitrepo.ChainNote{{Rev: stableGenesis, Note: foundingLink}}
	for _, rev := range linked {
		stable = append(stable, gitrepo.ChainNote{Rev: rev, Note: laterLink})
	}

	f.stable = map[string][]gitrepo.ChainNote{"widget": stable}
	f.ancestry = map[string]bool{stableGenesis + "..." + target: reaching}

	return f
}

// TestTagsWitnessAcrossBranches: a tag may sit on any protected branch,
// so its target is linked when any branch's ledger links it, and the
// missing link is a defect when any branch's genesis reaches it. Older
// than every genesis, it is unwitnessed, and each genesis is named.
func TestTagsWitnessAcrossBranches(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name    string
		f       *fakeTags
		verdict report.Verdict
		judged  string
		// origin is what excuses the missing link; "" for no excuse.
		origin string
	}{
		{
			name: "only the second branch's ledger links the target",
			f:    twoLedgers(unlinkedRev, true, unlinkedRev), verdict: report.VerdictPass, judged: "1",
		},
		{
			name: "only the second branch's genesis reaches an unlinked target",
			f:    twoLedgers(unlinkedRev, true), verdict: report.VerdictFail, judged: "1",
		},
		{
			name: "the target is older than every genesis",
			f:    twoLedgers(preGenesisRev, false), verdict: report.VerdictPass, judged: "0",
			origin: "none of the ledgers' founded geneses " + genesisRev + " and " + stableGenesis +
				" reaches target " + preGenesisRev,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rep := runTags(t, tt.f, &fakeTagVerifier{})
			if rep.Verdict() != tt.verdict {
				t.Fatalf("verdict = %s, want %s — findings: %+v", rep.Verdict(), tt.verdict, rep.Findings())
			}

			if got := tagFacts(t, rep)["tagsJudged:widget"]; got != tt.judged {
				t.Errorf("tagsJudged:widget = %q, want %s", got, tt.judged)
			}

			excused := encodeReport(t, rep).Excused

			switch {
			case tt.origin == "" && len(excused) != 0:
				t.Errorf("excused = %+v, want nothing excused", excused)
			case tt.origin != "" && (len(excused) != 1 || excused[0].Exception.Origin != tt.origin):
				t.Errorf("excused = %+v, want one, with the origin %q", excused, tt.origin)
			}
		})
	}
}

// TestTagsWithNoProtectedBranch: a policy that signs tags and protects
// no branch has no ledger, so no link can be witnessed. The signature is
// still judged.
func TestTagsWithNoProtectedBranch(t *testing.T) {
	t.Parallel()

	tv := &fakeTagVerifier{}

	rep, err := assert.Tags(t.Context(), loadTagsPolicy(t), repoPop(t, "acme/widget"),
		conformantTags(), tv, nil, report.NewJournal(), func(string, ...any) {})
	if err != nil {
		t.Fatalf("Tags = %v", err)
	}

	excused := encodeReport(t, rep).Excused

	want := "the ledger founds no chain, so no link on target " + linkedRev + " can be witnessed here"
	if len(excused) != 1 || excused[0].Exception.Origin != want {
		t.Errorf("excused = %+v, want one, with the origin %q", excused, want)
	}

	if tv.called != 1 {
		t.Errorf("signatures verified = %d, want the tag's one", tv.called)
	}
}
