// The environment a test hands a command (stele#592).

package cli

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/oci"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/verify"
)

// newTestEnv is an environment that reaches no network: the trusted
// root is the one TestMain fences, and no git fetch finds a remote. A
// test sets the fields its command is to be handed.
//
// Where a constructor is still a package variable too, the environment
// takes what the variable holds now, so a fixture shared with a command
// that is not handed an env yet serves both. Each line goes when its
// variable does.
func newTestEnv(t *testing.T) *env {
	t.Helper()

	e := newEnv(io.Discard, io.Discard)

	e.resolveTrustedRoot = resolveTrustedRoot
	e.newBundleVerifier = newBundleVerifier
	e.newStore = newStore
	e.newForge = newForge
	e.newGitSession = noRemotes
	e.openSourceGit = func(_ context.Context, dir string) (sourceGit, error) {
		return openSourceGit(dir)
	}
	e.newPinTags = func(log func(string, ...any)) (assert.TagResolver, func() error) {
		s := noRemotes(gitfetch.Want{Tags: true, Shallow: true}, log)

		return &checkedTags{s: s}, s.Close
	}

	return e
}

// noRemotes is a git session whose every remote is a path that is not
// there, so a test that fetches must build its repositories and say so
// (gitRemotes).
func noRemotes(want gitfetch.Want, log func(string, ...any)) *gitfetch.Session {
	return &gitfetch.Session{
		Remote: func(owner, repo string) string {
			return "file:///the-gate-does-not-reach-the-network/" + owner + "/" + repo
		},
		Want: want,
		Log:  log,
	}
}

// scriptedEnv is newTestEnv with the cryptographic verifier and the
// store scripted, and no history to walk.
func scriptedEnv(t *testing.T, bv verify.BundleVerifier, store verify.Store) *env {
	t.Helper()

	e := newTestEnv(t)

	e.newBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return bv, nil }
	e.newStore = func(bool) verify.Store { return store }
	e.openHistory = func(context.Context, string, *policy.ProtectedBranch) (*chain.History, error) {
		return nil, errors.New("no history in this test")
	}

	return e
}

// walks hands the environment's chain walk a scripted repository.
func (e *env) walks(src verify.HistorySource) {
	e.openHistory = func(ctx context.Context, _ string, b *policy.ProtectedBranch) (*chain.History, error) {
		return src.HistoryAt(ctx, b, b.Ref())
	}
}

// reads hands the environment's commands a scripted forge.
func (e *env) reads(f gh.Forge) { e.newForge = func() gh.Forge { return f } }

// proves hands them a scripted cryptographic verifier.
func (e *env) proves(bv verify.BundleVerifier) {
	e.newBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return bv, nil }
}

// fetches points every git fetch at the repositories given.
func (e *env) fetches(t *testing.T, repos map[string]*gittest.Repo) {
	t.Helper()

	e.newGitSession = gitRemotes(t, repos)
}

// pulls hands them a scripted registry.
func (e *env) pulls(r oci.Reader) { e.newOCIReader = func() oci.Reader { return r } }

// provesTags hands them a scripted tag-signature verifier.
func (e *env) provesTags(tv assert.TagVerifier) {
	e.newTagVerifier = func([]byte, string, string) (assert.TagVerifier, error) { return tv, nil }
}

// reverifies hands the full-depth walk a scripted engine.
func (e *env) reverifies(deep assert.DeepVerifier) {
	e.newDeepVerifier = func(
		vp *policy.Policy, tags assert.TagResolver, _ verify.BundleVerifier, _ sourceHistories,
	) (*assert.FullDepth, error) {
		return assert.NewFullDepth(deep, tags, *vp.Trust.Verdict.VerifierWorkflow, *vp.Trust.Provenance.SignerWorkflow)
	}
}

// runIn runs one command line in e, writing to the two streams given.
func runIn(t *testing.T, e *env, args []string, stdout, stderr io.Writer) int {
	t.Helper()

	in := *e
	in.stdout, in.stderr = stdout, stderr

	return run(t.Context(), &in, args)
}
