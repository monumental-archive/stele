package clitest_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/tbtest"
	"github.com/monumental-archive/stele/internal/verify"
)

// declared is the policy a repository is linked under.
func declared(t *testing.T) *policy.Policy {
	t.Helper()

	doc, err := policyfile.Load([]byte(clitest.Policy))
	if err != nil {
		t.Fatal(err)
	}

	return doc.Verify()
}

// opened is the repository as a walk reads it.
func opened(t *testing.T, r *clitest.SourceRepo) sourcechain.Clone {
	t.Helper()

	c, err := sourcechain.Open(t.Context(), r.Dir)
	if err != nil {
		t.Fatal(err)
	}

	return c
}

// TestSourceRepoIsLinked: the links are the ones the engine's walk
// accepts, one on each commit from the first linked, and each says the
// commit's own level.
func TestSourceRepoIsLinked(t *testing.T) {
	t.Parallel()

	r := clitest.NewSourceRepo(t)
	first := r.Commit("one")
	r.Link(clitest.Policy, first)

	second, third := r.Commit("two"), r.Commit("three")
	r.Link(clitest.Policy, third)

	p := declared(t)
	main := &p.Source.ProtectedBranches[0]

	h, err := opened(t, r).HistoryAt(t.Context(), main, main.Ref())
	if err != nil {
		t.Fatal(err)
	}

	noted, want := h.Noted(), []string{first, second, third}
	slices.Sort(noted)
	slices.Sort(want)

	if !slices.Equal(noted, want) {
		t.Errorf("the ledger notes %v, want %v", noted, want)
	}

	if author := r.Git("log", "-1", "--format=%an <%ae>", "refs/notes/commits"); author != "t <t@example.com>" {
		t.Errorf("the ledger was written by %s", author)
	}

	got, err := verify.Chain(p, verify.Repository{Owner: "acme", Name: "widget"}, main, h, r.BV, t.Logf)
	if err != nil || got.Links() != len(want) {
		t.Errorf("verify.Chain = %+v, %v, want %d links", got, err, len(want))
	}
}

// TestSourceRepoRecordsTheControlsGiven: a link records the control every
// link does, and each its test names beside it.
func TestSourceRepoRecordsTheControlsGiven(t *testing.T) {
	t.Parallel()

	r := clitest.NewSourceRepo(t)
	r.Link(clitest.Policy, r.Commit("one"), "ORG_SOURCE_TWO_PARTY_REVIEW")

	p := declared(t)
	main := &p.Source.ProtectedBranches[0]

	h, err := opened(t, r).HistoryAt(t.Context(), main, main.Ref())
	if err != nil {
		t.Fatal(err)
	}

	got, err := verify.Chain(p, verify.Repository{Owner: "acme", Name: "widget"}, main, h, r.BV, t.Logf)
	if err != nil {
		t.Fatal(err)
	}

	tip, ok := got.Tip()
	if !ok {
		t.Fatal("the chain has no tip")
	}

	want := []string{"ORG_SOURCE_GATED", "ORG_SOURCE_TWO_PARTY_REVIEW"}
	if recorded := slices.Sorted(slices.Values(tip.Properties())); !slices.Equal(recorded, want) {
		t.Errorf("the link records %q, want %q", recorded, want)
	}
}

// TestSourceRepoPublishesAVerdict: the envelope is one a stranger's read
// accepts at the tag's commit.
func TestSourceRepoPublishesAVerdict(t *testing.T) {
	t.Parallel()

	r := clitest.NewSourceRepo(t)
	commit := r.Commit("one")
	r.Link(clitest.Policy, commit)
	r.Annotated("v1.0.0", commit, "minter", true)

	p, at := declared(t), verify.Coords{Owner: "acme", Repo: "widget", Tag: "v1.0.0"}
	chains := verify.NewProtectedChains(p, at.Repository(), opened(t, r), r.BV, t.Logf)

	got, err := verify.SourceVSA(t.Context(), p, at, verify.Pins{Machinery: clitest.MachineryPin}, commit, chains,
		r.SourceVerdict(clitest.Policy, "v1.0.0"), r.BV)
	if want := []string{"SLSA_SOURCE_LEVEL_3", "ORG_SOURCE_GATED"}; err != nil || got.Commit() != commit ||
		!slices.Equal(got.Levels(), want) {
		t.Errorf("verify.SourceVSA = %+v, %v, want the link's levels at %s", got, err, commit)
	}
}

// TestSourceRepoRefusals: what cannot be linked, or has nothing to state
// a verdict from, fails the test that asked, by name.
func TestSourceRepoRefusals(t *testing.T) {
	t.Parallel()

	absent := strings.Repeat("e", 40)
	noVerdict := clitest.PolicyObject(t, clitest.Policy)

	trusted, ok := noVerdict["trust"].(map[string]any)
	if !ok {
		t.Fatal("the policy declares no trust")
	}

	delete(trusted, "verdict")

	linking := func(doc string) func(r *clitest.SourceRepo) {
		return func(r *clitest.SourceRepo) { r.Link(doc, absent) }
	}
	stating := func(doc, tag string, linked bool) func(r *clitest.SourceRepo) {
		return func(r *clitest.SourceRepo) {
			commit := r.Commit("one")
			r.Lightweight(tag, commit)

			if linked {
				r.Link(clitest.Policy, commit)
			}

			r.SourceVerdict(doc, tag)
		}
	}

	for name, tt := range map[string]struct {
		ask  func(r *clitest.SourceRepo)
		want string
	}{
		"a policy that is none":      {linking("{}"), "linking " + absent + ": policy: "},
		"a commit that is not there": {linking(clitest.Policy), "linking " + absent + ": gitrepo: ancestry "},
		"a branch the policy does not protect": {
			linking(strings.Replace(clitest.Policy, `"name": "main"`, `"name": "trunk"`, 1)),
			"linking " + absent + `: policy: "refs/heads/main" is not a protected branch`,
		},
		"a repository that is gone": {func(r *clitest.SourceRepo) {
			r.Dir = filepath.Join(r.Dir, "gone")
			r.Link(clitest.Policy, absent)
		}, "linking " + absent + ": gitrepo: "},
		"a verdict under a policy that is none": {
			stating("{}", "v1.0.0", true), "the source verdict of v1.0.0: policy: ",
		},
		"a verdict on a commit with no link": {
			stating(clitest.Policy, "v1.0.0", false),
			"the source verdict of v1.0.0: commit ",
		},
		"a verdict for a tag that is no release's": {
			stating(clitest.Policy, "other", true), "the source verdict of other: verify: tag ",
		},
		"a verdict the policy names no signer of": {
			stating(string(clitest.MustMarshal(t, noVerdict)), "v1.0.0", true),
			"the source verdict of v1.0.0: verify: the policy declares no trust.verdict",
		},
	} {
		dir := t.TempDir()

		got := tbtest.Refused(t, dir, func(tb testing.TB) {
			tb.Helper()

			r := clitest.NewSourceRepo(tb)
			r.Commit("zero")
			tt.ask(r)
		})
		if len(got.Said) != 1 || !strings.HasPrefix(got.Said[0], tt.want) || strings.Contains(got.Blamed, "clitest.") {
			t.Errorf("%s: refused %+v, want %q", name, got, tt.want)
		}
	}

	nowhere := tbtest.Refused(t, "", func(tb testing.TB) { tb.Helper(); clitest.NewSourceRepo(tb) })
	if len(nowhere.Said) != 1 || nowhere.Blamed != "" {
		t.Errorf("with nowhere to build: refused %+v, want one refusal at the call", nowhere)
	}
}
