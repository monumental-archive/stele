// How the command reaches a history: through a clone, in batches.

package verifycmd

import (
	"strconv"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/standin"
)

// TestTheHistoryOpenerReadsARealRepository: it opens a real clone
// and refuses a directory that is not one — the walk's first input is
// the checkout, and "no history" must be a refusal rather than an
// empty walk that reports coverage over nothing.
func TestTheHistoryOpenerReadsARealRepository(t *testing.T) {
	t.Parallel()

	built := gittest.New(t)
	built.Commit("one")
	protected := func(name string) *policy.ProtectedBranch {
		notesRef := "refs/notes/commits"

		return &policy.ProtectedBranch{Name: &name, NotesRef: &notesRef}
	}

	if _, err := openCloneHistory(t.Context(), built.Dir, protected("main")); err != nil {
		t.Errorf("openCloneHistory over a real clone = %v", err)
	}

	if h, err := openCloneHistory(t.Context(), built.Dir, protected("absent")); err == nil || h != nil {
		t.Errorf("openCloneHistory at a ref the clone does not have = %v, %v", h, err)
	}

	notARepo := t.TempDir()

	if _, err := openCloneHistory(t.Context(), notARepo, protected("main")); err == nil {
		t.Error("openCloneHistory accepted a directory that is not a clone")
	}
}

// walks runs `stele verify chain --json` over a repository a test linked,
// under the policy at the path given.
func walks(t *testing.T, r *clitest.SourceRepo, policyPath string) clitest.Ran {
	t.Helper()

	e := newVerifyEnv(clitest.NewEnv(t))
	e.proves(r.BV)

	return e.ran(t, []string{
		"verify", "chain", "--json", "--policy", policyPath, "--trusted-root", clitest.NewInputs(t).Root,
		"--repo", "acme/widget", "--git-dir", r.Dir,
	})
}

// TestChainReadsHistoryInBatches: `verify chain` starts as many git
// processes over a chain of six links as over a chain of three.
func TestChainReadsHistoryInBatches(t *testing.T) {
	policyPath := clitest.WritePolicy(t, clitest.Policy)

	starts := func(links int) []standin.Call {
		r := clitest.NewSourceRepo(t)
		for range links {
			r.Link(clitest.Policy, r.Commit("more"))
		}

		return clitest.GitStarts(t, func() {
			got := walks(t, r, policyPath)
			if got.Code != command.ExitOK {
				t.Fatalf("verify chain = %+v", got)
			}

			if said := factOf(clitest.DecodeReport(t, got.Stdout), "links"); said != strconv.Itoa(links) {
				t.Fatalf("links = %s, want %d", said, links)
			}
		})
	}

	three, six := starts(3), starts(6)
	if len(three) != len(six) {
		t.Fatalf("verify chain started %d git process(es) over 3 links and %d over 6, want the same:\n%v",
			len(three), len(six), six)
	}
}

// TestChainWalkAcceptsWhatTheEmitterWrote is the cross-leg law in one
// test: the note the emitter appends is the note this command walks. No
// link is assembled by hand, so a format change that broke one leg and
// not the other fails here rather than in a ledger. The walk reports no
// level: `stele level` alone computes one.
func TestChainWalkAcceptsWhatTheEmitterWrote(t *testing.T) {
	t.Parallel()

	r := clitest.NewSourceRepo(t)
	r.Link(clitest.Policy, r.Commit("one"))

	got := walks(t, r, clitest.WritePolicy(t, clitest.Policy))
	if got.Code != command.ExitOK {
		t.Fatalf("the walk ended %+v", got)
	}

	doc := clitest.DecodeReport(t, got.Stdout)
	if doc.Verdict == nil || *doc.Verdict != "PASS" || factOf(doc, "links") != "1" || factOf(doc, "sourceLevel") != "" {
		t.Errorf("the walk reported %s, want a pass over the one link and no level", got.Stdout)
	}
}
