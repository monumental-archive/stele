// The environment a test hands a command (stele#592).

package cli

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/verify"
)

// newTestEnv is an environment that reaches no network: the trusted
// root and the git fetches are the ones TestMain fences. A test sets
// the fields its command is to be handed.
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
	e.newAttestor = newAttestor
	e.newGitSession = newGitSession
	e.newOCIReader = newOCIReader
	e.newScanner = newScanner
	e.openSourceGit = func(_ context.Context, dir string) (sourceGit, error) {
		return openSourceGit(dir)
	}
	e.newPinTags = func(log func(string, ...any)) (assert.TagResolver, func() error) {
		s := newGitSession(gitfetch.Want{Tags: true, Shallow: true}, log)

		return &checkedTags{s: s}, s.Close
	}

	return e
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

// runIn runs one command line in e, writing to the two streams given.
func runIn(t *testing.T, e *env, args []string, stdout, stderr io.Writer) int {
	t.Helper()

	in := *e
	in.stdout, in.stderr = stdout, stderr

	return run(t.Context(), &in, args)
}
