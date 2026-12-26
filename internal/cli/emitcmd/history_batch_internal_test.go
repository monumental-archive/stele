// An emission reads its history in batches (stele#575): how many git
// processes it takes does not depend on how long the chain is. Real
// git end to end, counted by a stand-in on PATH that records each
// start and passes it on to the real one, so the count is of processes
// and not of calls to a scripted one.

package emitcmd

import (
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/standin"
)

// linked is a remote whose main carries n commits, each with a link.
func (w *splitWorld) linked(t *testing.T, n int) string {
	t.Helper()

	remote := w.remote(t)
	w.mustChain(t, cloneFlags(remote), splitGit(t, w.seed, "rev-parse", "HEAD"), "--genesis")

	tip := ""
	for range n - 1 {
		tip = w.commit(t, "more")
	}

	w.publish(t, remote)
	w.mustChain(t, cloneFlags(remote), tip)

	return remote
}

// TestChainEmissionReadsHistoryInBatches: `emit chain` for one pushed
// revision starts as many git processes when six linked commits lie
// between it and genesis as when three do.
func TestChainEmissionReadsHistoryInBatches(t *testing.T) {
	starts := func(links int) []standin.Call {
		w := newSplitWorld(t)
		remote := w.linked(t, links)
		pushed := w.commit(t, "the push")
		w.publish(t, remote)

		dir := clone(t, remote)
		got := clitest.GitStarts(t, func() { w.mustChain(t, dirFlags(dir), pushed) })
		w.walk(t, remote)

		return got
	}

	three, six := starts(3), starts(6)
	if len(three) != len(six) {
		t.Fatalf("emit chain started %d git process(es) over 3 linked commits and %d over 6, want the same:\n%v",
			len(three), len(six), six)
	}
}
