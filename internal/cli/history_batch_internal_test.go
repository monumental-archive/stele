// The walks read a history in batches (stele#575): how many git
// processes one takes does not depend on how long the chain is. Real
// git end to end, counted by a stand-in on PATH that records each
// start and passes it on to the real one, so the count is of processes
// and not of calls to a scripted one.

package cli

import (
	"bytes"
	"os"
	"os/exec"
	"strconv"
	"testing"

	"github.com/monumental-archive/stele/internal/standin"
)

// gitStarts runs fn with the git on PATH replaced by a stand-in that
// passes each call on to the real one, and returns the arguments of
// every git it started.
func gitStarts(t *testing.T, fn func()) [][]string {
	t.Helper()

	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}

	dir := standin.Plant(t, "git", &standin.Spec{PassOn: git})
	path := os.Getenv("PATH")

	t.Setenv("PATH", dir+string(os.PathListSeparator)+path)
	fn()
	t.Setenv("PATH", path)

	starts := standin.Calls(t, dir)
	if len(starts) == 0 {
		t.Fatal("no git was started")
	}

	return starts
}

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

// TestChainReadsHistoryInBatches: `verify chain` starts as many git
// processes over a chain of six links as over a chain of three.
func TestChainReadsHistoryInBatches(t *testing.T) {
	starts := func(links int) [][]string {
		w := newSplitWorld(t)
		dir := clone(t, w.linked(t, links))

		return gitStarts(t, func() {
			var stdout, stderr bytes.Buffer

			code := runIn(t, w.env, []string{
				"verify", "chain", "--json",
				"--policy", w.px.policy, "--trusted-root", w.px.root,
				"--repo", "acme/widget", "--git-dir", dir,
			}, &stdout, &stderr)
			if code != exitOK {
				t.Fatalf("verify chain = %d: %s", code, stderr.String())
			}

			if got, want := factOf(decodeReport(t, &stdout), "links"), strconv.Itoa(links); got != want {
				t.Fatalf("links = %s, want %s", got, want)
			}
		})
	}

	three, six := starts(3), starts(6)
	if len(three) != len(six) {
		t.Fatalf("verify chain started %d git process(es) over 3 links and %d over 6, want the same:\n%q",
			len(three), len(six), six)
	}
}

// TestChainEmissionReadsHistoryInBatches: `emit chain` for one pushed
// revision starts as many git processes when six linked commits lie
// between it and genesis as when three do.
func TestChainEmissionReadsHistoryInBatches(t *testing.T) {
	starts := func(links int) [][]string {
		w := newSplitWorld(t)
		remote := w.linked(t, links)
		pushed := w.commit(t, "the push")
		w.publish(t, remote)

		dir := clone(t, remote)
		splitGit(t, dir, "config", "user.name", "t")
		splitGit(t, dir, "config", "user.email", "t@example.com")

		got := gitStarts(t, func() { w.mustChain(t, []string{"--git-dir", dir}, pushed) })
		w.walk(t, remote)

		return got
	}

	three, six := starts(3), starts(6)
	if len(three) != len(six) {
		t.Fatalf("emit chain started %d git process(es) over 3 linked commits and %d over 6, want the same:\n%q",
			len(three), len(six), six)
	}
}
