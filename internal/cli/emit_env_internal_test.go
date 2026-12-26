package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/verify"
)

// newEmitTestEnv is an emit environment that reaches no forge, no
// signing identity and no git remote but one on this disk.
func newEmitTestEnv(t *testing.T) *emitEnv {
	t.Helper()

	return fencedEmit(newEmitEnv(clitest.NewEnv(t)))
}

// scriptedEmit is newEmitTestEnv with the cryptographic verifier and the
// store scripted.
func scriptedEmit(t *testing.T, bv verify.BundleVerifier, store verify.Store) *emitEnv {
	t.Helper()

	return fencedEmit(newEmitEnv(scripted(t, bv, store)))
}

// fencedEmit replaces what emit alone would leave the machine through.
func fencedEmit(e *emitEnv) *emitEnv {
	e.resolveCommit = func(ctx context.Context, owner, repo, ref string) (string, bool, error) {
		return clitest.NoForge().CommitSHA(ctx, owner, repo, ref)
	}
	e.newSigner = func(string) emit.Signer { return noSigner{} }
	// A remote on this disk alone, and so the push that follows.
	e.cloneEmitGit = func(
		ctx context.Context, dir, notesRef, remote, token, branch string, author gitrepo.Author,
	) (emit.Git, error) {
		if !filepath.IsAbs(remote) {
			return nil, fmt.Errorf("%w: %s", clitest.ErrNoNetwork, remote)
		}

		return cloneEmitGit(ctx, dir, notesRef, remote, token, branch, author)
	}

	return e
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

// signs hands them a scripted signer.
func (e *emitEnv) signs(s emit.Signer) { e.newSigner = func(string) emit.Signer { return s } }

// stamps stops their clock.
func (e *emitEnv) stamps(at time.Time) { e.Clock = func() time.Time { return at } }

// resolves hands them the forge's answer to which commit a ref names.
func (e *emitEnv) resolves(sha string, ok bool, err error) {
	e.resolveCommit = func(context.Context, string, string, string) (string, bool, error) { return sha, ok, err }
}

// emitsInto hands them a scripted repository to emit a chain into.
func (e *emitEnv) emitsInto(g emit.Git, err error) {
	e.openEmitGit = func(context.Context, string, string, string, string, gitrepo.Author) (emit.Git, error) {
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
