package assertcmd

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/ctlog"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/oci"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/verify"
)

// over declares the command over e, with base for what every command is
// handed.
func (e *assertEnv) over(base *command.Env) *command.Node {
	in := *e
	in.Env = base

	return assertCommand(&in)
}

// run runs one `stele assert` command line in e, writing to the two streams
// given.
func (e *assertEnv) run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return clitest.RunIn(ctx, e.Env, e.over, args, stdout, stderr)
}

// ran is run for a test that reads what the run wrote.
func (e *assertEnv) ran(t *testing.T, args []string) clitest.Ran {
	t.Helper()

	return clitest.RanIn(t.Context(), e.Env, e.over, args)
}

// sweep fails each write the command line makes, in turn.
func (e *assertEnv) sweep(t *testing.T, args []string) {
	t.Helper()

	clitest.SweepIn(t, e.Env, e.over, args)
}

// listedForge is a forge asked for nothing but the repositories it lists.
type listedForge struct {
	gh.Forge

	repos []string
}

// ListRepos implements gh.RepoLister.
func (f *listedForge) ListRepos(context.Context, string) ([]gh.Repo, error) {
	out := make([]gh.Repo, 0, len(f.repos))
	for _, name := range f.repos {
		out = append(out, gh.Repo{Name: name})
	}

	return out, nil
}

// fetches points every git fetch at the repositories given.
func (e *assertEnv) fetches(t *testing.T, repos map[string]*gittest.Repo) {
	t.Helper()

	e.NewGitSession = clitest.GitRemotes(t, repos)
}

// pulls hands them a scripted registry.
func (e *assertEnv) pulls(r oci.Reader) { e.NewOCIReader = func() oci.Reader { return r } }

// proves scripts the cryptographic verifier.
func (e *assertEnv) proves(bv verify.BundleVerifier) {
	e.NewBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return bv, nil }
}

// reads scripts the forge.
func (e *assertEnv) reads(f gh.Forge) { e.NewForge = func() gh.Forge { return f } }

// provesTags hands them a scripted tag-signature verifier.
func (e *assertEnv) provesTags(tv assert.TagVerifier) {
	e.newTagVerifier = func([]byte, string, string) (assert.TagVerifier, error) { return tv, nil }
}

// reverifies hands the full-depth walk a scripted engine.
func (e *assertEnv) reverifies(deep assert.DeepVerifier) {
	e.newDeepVerifier = func(
		vp *policy.Policy, tags assert.TagResolver, _ verify.BundleVerifier, _ sourcechain.Histories,
	) (*assert.FullDepth, error) {
		return assert.NewFullDepth(deep, tags, *vp.Trust.Verdict.VerifierWorkflow, *vp.Trust.Provenance.SignerWorkflow)
	}
}

// passesDeep hands the full-depth walk an engine that passes every
// release, and a tag resolver that fetches nothing.
func (e *assertEnv) passesDeep() {
	e.reverifies(passDeep{})

	build := e.newDeepVerifier
	e.newDeepVerifier = func(
		vp *policy.Policy, _ assert.TagResolver, bv verify.BundleVerifier, served sourcechain.Histories,
	) (*assert.FullDepth, error) {
		return build(vp, passDeep{}, bv, served)
	}
}

// TestNewAssertEnvReadsTheLiveLog: a certificate log is read over the
// live client, and its reads are bounded by the wall clock.
func TestNewAssertEnvReadsTheLiveLog(t *testing.T) {
	t.Parallel()

	e := newAssertEnv(clitest.NewEnv(t))

	if _, ok := e.newLogHTTP().(*http.Client); !ok {
		t.Errorf("newLogHTTP = %T, want the live client", e.newLogHTTP())
	}

	if _, ok := e.newLogClock().(ctlog.WallClock); !ok {
		t.Errorf("newLogClock = %T, want the wall clock", e.newLogClock())
	}
}

func TestAssertHelp(t *testing.T) {
	t.Parallel()

	clitest.Help(t, newAssertEnv(clitest.NewEnv(t)).over, filepath.Join("testdata", "assert-help"))
}
