// The environment a test hands a command (stele#592).

package cli

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/oci"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// newTestEnv is an environment that reaches no network: a trusted root
// is resolved from a file alone, and no git fetch finds a remote. A test
// sets the fields its command is to be handed.
func newTestEnv(t *testing.T) *env {
	t.Helper()

	e := newEnv(io.Discard, io.Discard)

	e.resolveTrustedRoot = noInstance
	e.newGitSession = noRemotes
	e.newPinTags = func(log func(string, ...any)) (assert.TagResolver, func() error) {
		s := noRemotes(gitfetch.Want{Tags: true, Shallow: true}, log)

		return &checkedTags{s: s}, s.Close
	}

	return e
}

// noInstance resolves a trusted root that is a file, which is just a
// read, and refuses the one that is fetched from a TUF instance: a test
// that means to fetch one hands its own resolver.
func noInstance(ctx context.Context, p trust.RootPlan) ([]byte, error) {
	if p.Origin == trust.OriginTUF {
		return nil, errors.New("the gate does not reach the network: plan " + p.Describe())
	}

	return trust.ResolveRoot(ctx, p)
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
	e.openHistory = func(context.Context, string, string, string) (*chain.History, error) {
		return nil, errors.New("no history in this test")
	}

	return e
}

// walks hands the environment's chain walk a scripted repository.
func (e *env) walks(src verify.HistorySource) {
	e.openHistory = func(ctx context.Context, _, _, ref string) (*chain.History, error) { return src.HistoryAt(ctx, ref) }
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

// signs hands them a scripted signer.
func (e *env) signs(s emit.Signer) { e.newSigner = func(string) emit.Signer { return s } }

// stamps stops their clock.
func (e *env) stamps(at time.Time) { e.clock = func() time.Time { return at } }

// resolves hands them the forge's answer to which commit a ref names.
func (e *env) resolves(sha string, ok bool, err error) {
	e.resolveCommit = func(context.Context, string, string, string) (string, bool, error) { return sha, ok, err }
}

// emitsInto hands them a scripted repository to emit a chain into.
func (e *env) emitsInto(g emit.Git, err error) {
	e.openEmitGit = func(context.Context, string, string, string, string) (emit.Git, error) { return g, err }
}

// runIn runs one command line in e, writing to the two streams given.
func runIn(t *testing.T, e *env, args []string, stdout, stderr io.Writer) int {
	t.Helper()

	in := *e
	in.stdout, in.stderr = stdout, stderr

	return run(t.Context(), &in, args)
}
