package assert_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/report"
)

// unreachableRev is a linked revision no branch and no tag reaches —
// a commit on a branch deleted after its link was noted (stele#408).
const unreachableRev = "0000000000000000000000000000000000000009"

// unreachableLine is what the run says, once per such link.
func unreachableLine(rev string) string {
	return "assert: tags: widget: the ledger links " + rev +
		", a commit no branch or tag reaches — it witnesses no tag"
}

// TestTagsUnreachableGenesisWitnessesNothing (stele#408): a genesis no
// branch or tag reaches is an ancestor of no tag's target, so the walk
// asks nothing of it. Its link stays linked, the run names it and the
// report counts it; the horizon is named from the genesis that is
// reachable.
func TestTagsUnreachableGenesisWitnessesNothing(t *testing.T) {
	t.Parallel()

	f := preGenesisTags()
	f.stable = map[string][]gitrepo.ChainNote{"widget": {{Rev: unreachableRev, Note: foundingLink}}}
	f.unheld = map[string]bool{unreachableRev: true}

	run := runTagsLogged(t, f, &fakeTagVerifier{})
	rep, lines := run.rep, run.lines
	doc := encodeReport(t, rep)

	if len(doc.Excused) != 1 {
		t.Fatalf("excused = %+v, want the one link finding the horizon excuses", doc.Excused)
	}

	want := "the ledger's founded genesis " + genesisRev + " does not reach target " + preGenesisRev
	if got := doc.Excused[0].Exception.Origin; got != want {
		t.Fatalf("origin = %q, want %q", got, want)
	}

	if !slices.Contains(lines, unreachableLine(unreachableRev)) {
		t.Fatalf("the run does not name the skipped link:\n%q", lines)
	}

	if got := tagFacts(t, rep)["unreachableLinks:widget"]; got != "1" {
		t.Fatalf("unreachableLinks:widget = %q, want 1", got)
	}
}

// TestTagsEveryLinkUnreachableFoundsNoChain: a ledger none of whose
// links a branch or tag reaches witnesses nothing — the existing
// unfounded wording, every link named and counted, and the walk still
// judges, never refuses.
func TestTagsEveryLinkUnreachableFoundsNoChain(t *testing.T) {
	t.Parallel()

	f := preGenesisTags()
	f.unheld = map[string]bool{genesisRev: true, linkedRev: true}

	run := runTagsLogged(t, f, &fakeTagVerifier{})
	rep, lines := run.rep, run.lines
	doc := encodeReport(t, rep)

	if len(doc.Excused) != 1 {
		t.Fatalf("excused = %+v, want the one link finding the horizon excuses", doc.Excused)
	}

	want := "the ledger founds no chain, so no link on target " + preGenesisRev + " can be witnessed here"
	if got := doc.Excused[0].Exception.Origin; got != want {
		t.Fatalf("origin = %q, want %q", got, want)
	}

	for _, rev := range []string{genesisRev, linkedRev} {
		if !slices.Contains(lines, unreachableLine(rev)) {
			t.Fatalf("the run does not name %s:\n%q", rev, lines)
		}
	}

	if got := tagFacts(t, rep)["unreachableLinks:widget"]; got != "2" {
		t.Fatalf("unreachableLinks:widget = %q, want 2", got)
	}
}

// TestTagsCountsNoUnreachableLink: the count is stated on every run
// whose ledger the walk read, zero included.
func TestTagsCountsNoUnreachableLink(t *testing.T) {
	t.Parallel()

	rep := runTags(t, conformantTags(), &fakeTagVerifier{})

	if got := tagFacts(t, rep)["unreachableLinks:widget"]; got != "0" {
		t.Fatalf("unreachableLinks:widget = %q, want 0 — the count is stated when the ledger was read", got)
	}
}

// TestTagsReadsAnAbsentLedgerAsAnEmptyOne: a repository with no notes
// ref founds no chain, and its report still states the count.
func TestTagsReadsAnAbsentLedgerAsAnEmptyOne(t *testing.T) {
	t.Parallel()

	f := conformantTags()
	delete(f.notes, "widget")

	rep := runTags(t, f, &fakeTagVerifier{})
	doc := encodeReport(t, rep)

	if len(doc.Excused) != 1 {
		t.Fatalf("excused = %+v, want the one link finding the horizon excuses", doc.Excused)
	}

	want := "the ledger founds no chain, so no link on target " + linkedRev + " can be witnessed here"
	if got := doc.Excused[0].Exception.Origin; got != want {
		t.Fatalf("origin = %q, want %q", got, want)
	}

	if got := tagFacts(t, rep)["unreachableLinks:widget"]; got != "0" {
		t.Fatalf("unreachableLinks:widget = %q, want 0", got)
	}
}

// TestTagsGitFailingStillCannotJudge: only a commit the fetch does not
// hold is skipped. git failing on the presence read ends the walk: the
// run could not see, which says nothing about the tags. It names the
// first revision in id order, on every run (stele#414).
func TestTagsGitFailingStillCannotJudge(t *testing.T) {
	t.Parallel()

	failing := errors.New("git cat-file -e: exit status 128: fatal: unable to read the object store")

	f := conformantTags()
	f.torn = map[string]error{"Reachable": failing}

	want := "assert: commit " + genesisRev + " of acme/widget: " + failing.Error()

	_, err := assert.Tags(t.Context(), loadTagsPolicy(t), repoPop(t, "acme/widget"),
		f, &fakeTagVerifier{}, mainOnly, report.NewJournal(), func(string, ...any) {})
	if err == nil || err.Error() != want {
		t.Fatalf("Tags = %v, want %q", err, want)
	}
}
