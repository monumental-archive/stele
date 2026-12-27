package verifycmd

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/standin"
	"github.com/monumental-archive/stele/internal/verify"
)

// over declares the command over e, with base for what every command is
// handed.
func (e *verifyEnv) over(base *command.Env) *command.Node {
	in := *e
	in.Env = base

	return verifyCommand(&in)
}

// run runs one `stele verify` command line in e, writing to the two streams
// given.
func (e *verifyEnv) run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return clitest.RunIn(ctx, e.Env, e.over, args, stdout, stderr)
}

// ran is run for a test that reads what the run wrote.
func (e *verifyEnv) ran(t *testing.T, args []string) clitest.Ran {
	t.Helper()

	return clitest.RanIn(t.Context(), e.Env, e.over, args)
}

// sweep fails each write the command line makes, in turn.
func (e *verifyEnv) sweep(t *testing.T, args []string) {
	t.Helper()

	clitest.SweepIn(t, e.Env, e.over, args)
}

// scriptedVerify is a verify environment with the cryptographic verifier
// and the store scripted, every tag at the release world's commit, and no
// history to walk.
func scriptedVerify(t *testing.T, bv verify.BundleVerifier, store verify.Store) *verifyEnv {
	t.Helper()

	e := newVerifyEnv(clitest.NewEnv(t))
	e.proves(bv)
	e.NewStore = func(bool) verify.Store { return store }
	e.openHistory = func(context.Context, string, *policy.ProtectedBranch) (*chain.History, error) {
		return nil, errors.New("no history in this test")
	}
	e.newPinTags = func(func(string, ...any)) (assert.TagResolver, func() error) {
		return fixedTags{sha: clitest.ReleaseRev}, func() error { return nil }
	}

	return e
}

// proves scripts the cryptographic verifier.
func (e *verifyEnv) proves(bv verify.BundleVerifier) {
	e.NewBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return bv, nil }
}

// reads scripts the forge.
func (e *verifyEnv) reads(f gh.Forge) { e.NewForge = func() gh.Forge { return f } }

// walks hands the environment's chain walk a scripted repository.
func (e *verifyEnv) walks(src verify.HistorySource) {
	e.openHistory = func(ctx context.Context, _ string, b *policy.ProtectedBranch) (*chain.History, error) {
		return src.HistoryAt(ctx, b, b.Ref())
	}
}

// TestMain lets the binary serve as its own stand-in git
// (internal/standin).
func TestMain(m *testing.M) { os.Exit(standin.Main(m)) }

func TestVerifyHelp(t *testing.T) {
	t.Parallel()

	clitest.Help(t, newVerifyEnv(clitest.NewEnv(t)).over, filepath.Join("testdata", "verify-help"))
}
