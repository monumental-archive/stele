// The walks read a history in batches (stele#575): how many git
// processes one takes does not depend on how long the chain is. Real
// git end to end, counted by a git on PATH that records each start and
// then runs the real one, so the count is of processes and not of
// calls to a seam.

package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

// gitStarts runs fn with the git on PATH replaced by a recorder and
// returns the command line of every git it started.
func gitStarts(t *testing.T, fn func()) [][]byte {
	t.Helper()

	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	record := filepath.Join(dir, "starts")
	script := "#!/bin/sh\necho \"$*\" >> '" + record + "'\nexec '" + git + "' \"$@\"\n"

	//nolint:gosec // G306: the recorder must be executable
	if werr := os.WriteFile(filepath.Join(dir, "git"), []byte(script), 0o700); werr != nil {
		t.Fatal(werr)
	}

	path := os.Getenv("PATH")

	t.Setenv("PATH", dir+string(os.PathListSeparator)+path)
	fn()
	t.Setenv("PATH", path)

	starts, err := os.ReadFile(record) //nolint:gosec // G304: the recorder's own file
	if err != nil {
		t.Fatalf("no git was started: %v", err)
	}

	return bytes.Split(bytes.TrimSpace(starts), []byte("\n"))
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
	realHistory := openHistory

	starts := func(links int) [][]byte {
		w := newSplitWorld(t)
		openHistory = realHistory // newSplitWorld scripts it; this walk is over real git
		dir := clone(t, w.linked(t, links))

		return gitStarts(t, func() {
			var stdout, stderr bytes.Buffer

			code := Run([]string{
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
		t.Fatalf("verify chain started %d git process(es) over 3 links and %d over 6, want the same:\n%s",
			len(three), len(six), bytes.Join(six, []byte("\n")))
	}
}

// TestChainEmissionReadsHistoryInBatches: `emit chain` for one pushed
// revision starts as many git processes when six linked commits lie
// between it and genesis as when three do.
func TestChainEmissionReadsHistoryInBatches(t *testing.T) {
	starts := func(links int) [][]byte {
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
		t.Fatalf("emit chain started %d git process(es) over 3 linked commits and %d over 6, want the same:\n%s",
			len(three), len(six), bytes.Join(six, []byte("\n")))
	}
}
