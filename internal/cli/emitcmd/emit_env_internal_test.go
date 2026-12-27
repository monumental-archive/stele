package emitcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/standin"
	"github.com/monumental-archive/stele/internal/verify"
)

// TestMain lets the binary serve as its own stand-in cosign
// (internal/standin, stele#320).
func TestMain(m *testing.M) { os.Exit(standin.Main(m)) }

// newEmitTestEnv is an emit environment that reaches no forge, no
// signing identity and no git remote but one on this disk.
func newEmitTestEnv(t *testing.T) *emitEnv {
	t.Helper()

	e := newEmitEnv(clitest.NewEnv(t))

	e.resolveCommit = func(ctx context.Context, owner, repo, ref string) (string, bool, error) {
		return clitest.NoForge().CommitSHA(ctx, owner, repo, ref)
	}
	e.newSigner = func(string) emit.Signer { return noSigner{} }
	// A remote on this disk alone, and so the push that follows.
	clone := e.cloneEmitGit
	e.cloneEmitGit = func(
		ctx context.Context, dir, notesRef, remote, token, branch string, author gitrepo.Author,
	) (chainGit, error) {
		if !filepath.IsAbs(remote) {
			return nil, fmt.Errorf("%w: %s", clitest.ErrNoNetwork, remote)
		}

		return clone(ctx, dir, notesRef, remote, token, branch, author)
	}

	return e
}

// scriptedEmit is newEmitTestEnv with the cryptographic verifier and the
// store scripted.
func scriptedEmit(t *testing.T, bv verify.BundleVerifier, store verify.Store) *emitEnv {
	t.Helper()

	e := newEmitTestEnv(t)
	e.proves(bv)
	e.NewStore = func(bool) verify.Store { return store }

	return e
}

// releaseClone is a clone holding the release world's tag at the commit
// its provenance names, and no history.
type releaseClone struct{}

func (releaseClone) TagRefs(context.Context) ([]gitrepo.TagRef, error) {
	return []gitrepo.TagRef{{Name: clitest.ReleaseTag}}, nil
}

func (releaseClone) ResolveTag(context.Context, gitrepo.TagRef) (string, *gitrepo.TagObject, error) {
	return clitest.ReleaseRev, nil, nil
}

func (releaseClone) HistoryAt(context.Context, *policy.ProtectedBranch, string) (*chain.History, error) {
	return nil, errors.New("this clone holds the tag alone")
}

// tagsRelease hands the environment that clone, whatever directory names
// it.
func (e *emitEnv) tagsRelease() {
	e.openSourceGit = func(context.Context, string) (sourcechain.Git, error) { return releaseClone{}, nil }
}

// noSigner is the signer of a test that scripted none: cosign itself
// would ask a certificate authority.
type noSigner struct{}

func (noSigner) Check(context.Context) error { return clitest.ErrNoNetwork }

func (noSigner) Sign(context.Context, []byte) ([]byte, error) { return nil, clitest.ErrNoNetwork }

// over declares the command over e, with base for what every command is
// handed.
func (e *emitEnv) over(base *command.Env) *command.Node {
	in := *e
	in.Env = base

	return emitCommand(&in)
}

// run runs one `stele emit` command line in e, writing to the two streams
// given.
func (e *emitEnv) run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return clitest.RunIn(ctx, e.Env, e.over, args, stdout, stderr)
}

// ran is run for a test that reads what the run wrote.
func (e *emitEnv) ran(t *testing.T, args []string) clitest.Ran {
	t.Helper()

	return clitest.RanIn(t.Context(), e.Env, e.over, args)
}

// sweep fails each write the command line makes, in turn.
func (e *emitEnv) sweep(t *testing.T, args []string) {
	t.Helper()

	clitest.SweepIn(t, e.Env, e.over, args)
}

// proves scripts the cryptographic verifier.
func (e *emitEnv) proves(bv verify.BundleVerifier) {
	e.NewBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return bv, nil }
}

// reads scripts the forge.
func (e *emitEnv) reads(f gh.Forge) { e.NewForge = func() gh.Forge { return f } }

// finds hands them the process's variables, by name.
func (e *emitEnv) finds(vars map[string]string) {
	e.Getenv = func(name string) string { return vars[name] }
}

// signs hands them a scripted signer.
func (e *emitEnv) signs(s emit.Signer) { e.newSigner = func(string) emit.Signer { return s } }

// stamps stops their clock.
func (e *emitEnv) stamps(at time.Time) { e.Clock = func() time.Time { return at } }

// resolves hands them the forge's answer to which commit a ref names.
func (e *emitEnv) resolves(sha string, ok bool, err error) {
	e.resolveCommit = func(context.Context, string, string, string) (string, bool, error) { return sha, ok, err }
}

// emitsInto hands them a scripted repository to emit a chain into.
func (e *emitEnv) emitsInto(g chainGit, err error) {
	e.openEmitGit = func(context.Context, string, string, string, string, gitrepo.Author) (chainGit, error) {
		return g, err
	}
}

// TestNewEmitTestEnvReachesNothing: each way out an unscripted emit
// could take refuses.
func TestNewEmitTestEnvReachesNothing(t *testing.T) {
	t.Parallel()

	e := newEmitTestEnv(t)

	for name, reach := range map[string]func(ctx context.Context) error{
		"a ref's commit": func(ctx context.Context) error {
			_, _, err := e.resolveCommit(ctx, "acme", "widget", "main")

			return err
		},
		"the signer's check": func(ctx context.Context) error { return e.newSigner("").Check(ctx) },
		"the signer": func(ctx context.Context) error {
			_, err := e.newSigner("").Sign(ctx, nil)

			return err
		},
		"a clone": func(ctx context.Context) error {
			_, err := e.cloneEmitGit(ctx, t.TempDir(), splitNotesRef, "https://forge.example/acme/widget.git",
				"", "refs/heads/main", splitAuthor())

			return err
		},
	} {
		if err := reach(t.Context()); !errors.Is(err, clitest.ErrNoNetwork) {
			t.Errorf("%s: %v, want %q", name, err, clitest.ErrNoNetwork)
		}
	}
}

func TestEmitHelp(t *testing.T) {
	t.Parallel()

	clitest.Help(t, newEmitEnv(clitest.NewEnv(t)).over, filepath.Join("testdata", "emit-help"))
}
