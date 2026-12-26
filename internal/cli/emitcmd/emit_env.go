package emitcmd

import (
	"context"

	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/trust"
)

// emitEnv is what `stele emit` is handed.
type emitEnv struct {
	*command.Env

	// openSourceGit opens the clone a source verdict is held against.
	openSourceGit func(ctx context.Context, dir string) (sourcechain.Git, error)
	// newSigner builds the signer of what emit renders; it stages the
	// bytes in workDir.
	newSigner func(workDir string) emit.Signer
	// openEmitGit opens the clone a chain is emitted from; its ledger is
	// fetched from and pushed to remote, and its notes written by author.
	openEmitGit func(
		ctx context.Context, dir, notesRef, remote, token string, author gitrepo.Author,
	) (chainGit, error)
	// cloneEmitGit prepares that clone in dir. Apart from openEmitGit
	// because it is the one that networks, and a run that does not ask
	// for it does not.
	cloneEmitGit func(
		ctx context.Context, dir, notesRef, remote, token, branch string, author gitrepo.Author,
	) (chainGit, error)
	// resolveCommit is the forge's answer to which commit a ref names.
	resolveCommit func(ctx context.Context, owner, repo, ref string) (string, bool, error)
	// verifyTagSignature proves one release tag's signature.
	verifyTagSignature func(
		ctx context.Context, rootJSON, payload, sig []byte, id trust.TagIdentity, floor trust.TagFloor,
	) (*trust.TagVerdict, error)
}

// newEmitEnv is the environment the binary runs the command in.
func newEmitEnv(base *command.Env) *emitEnv {
	return &emitEnv{
		Env: base,

		openSourceGit: func(ctx context.Context, dir string) (sourcechain.Git, error) {
			return sourcechain.Open(ctx, dir)
		},
		newSigner: func(workDir string) emit.Signer { return cosignSigner{dir: workDir} },
		openEmitGit: func(
			ctx context.Context, dir, notesRef, remote, token string, author gitrepo.Author,
		) (chainGit, error) {
			return openEmitGit(ctx, dir, notesRef, remote, token, author)
		},
		cloneEmitGit: func(
			ctx context.Context, dir, notesRef, remote, token, branch string, author gitrepo.Author,
		) (chainGit, error) {
			return cloneEmitGit(ctx, dir, notesRef, remote, token, branch, author)
		},
		resolveCommit: func(ctx context.Context, owner, repo, ref string) (string, bool, error) {
			return gh.New(base.ForgeToken()).CommitSHA(ctx, owner, repo, ref)
		},
		verifyTagSignature: sourcechain.VerifyTagSignature,
	}
}
