package assertcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/chain/chaintest"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gittest"
)

// TestAssertTagsJudgesPastAnUnreachableLink (stele#408): a ledger that
// links a commit no branch and no tag reaches — here a branch deleted
// after its commit was linked — no longer costs the repository its
// whole tag judgment. The fetch does not hold that commit, so it is an
// ancestor of no tag target and witnesses nothing: it is counted and
// named, and the tag is judged by the ledger's genesis.
func TestAssertTagsJudgesPastAnUnreachableLink(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	r := gittest.New(t)
	r.Commit("feat: c1")
	r.Git("checkout", "-q", "-b", "gone")
	unreachable := r.Commit("feat: g1, on a branch deleted after its link was noted")
	r.Git("checkout", "-q", "main")
	c2 := r.Commit("feat: c2")
	c3 := r.Commit("feat: c3")

	founding := chaintest.Link(chaintest.Founding)
	r.Note("refs/notes/commits", c2, founding)

	for _, rev := range []string{c3, unreachable} {
		r.Note("refs/notes/commits", rev, chaintest.Link(chaintest.Following(c2, founding)))
	}

	r.Annotated("v1.0.0", c3, "release-mint[bot]", true)
	r.Git("branch", "-D", "gone")

	e.fetches(t, map[string]*gittest.Repo{"acme/widget": r})
	e.provesTags(scriptedTagVerifier{})

	policy := tagsPolicy(t)
	root := filepath.Join(t.TempDir(), "root.json")

	if err := os.WriteFile(root, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "tags", "--repo", "acme/widget", "--policy", policy, "--trusted-root", root, "--json",
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s", code, command.ExitOK, stdout.String(), stderr.String())
	}

	for _, want := range []string{`"verdict":"PASS"`, `{"name":"unreachableLinks:widget","value":"1"}`} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("the report does not carry %s:\n%s", want, stdout.String())
		}
	}

	for _, want := range []string{
		"assert: tags: widget: the ledger links " + unreachable +
			", a commit no branch or tag reaches — it witnesses no tag",
		"widget: 1 tag(s) listed, 0 excluded (releasesFrom declares no start), 1 in population: 1 judged, 0 unjudgeable",
	} {
		if !strings.Contains(stderr.String(), want) {
			t.Fatalf("the run does not say %q:\n%s", want, stderr.String())
		}
	}
}
