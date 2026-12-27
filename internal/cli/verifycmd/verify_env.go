package verifycmd

import (
	"context"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/oci"
	"github.com/monumental-archive/stele/internal/policy"
)

// verifyEnv is what `stele verify` is handed.
type verifyEnv struct {
	*command.Env

	// openHistory reads a protected branch's chain history from a local
	// clone.
	openHistory func(ctx context.Context, dir string, b *policy.ProtectedBranch) (*chain.History, error)
	// openSourceGit opens the clone a source verdict is held against.
	openSourceGit func(ctx context.Context, dir string) (sourcechain.Git, error)
	// newPinTags builds the tag resolver the release's commit and the
	// signing pins are read through; the func it returns removes what the
	// resolver fetched.
	newPinTags func(log func(string, ...any)) (assert.TagResolver, func() error)
	// newStatementReader builds the registry read of an index's
	// per-platform provenance.
	newStatementReader func() oci.StatementReader
}

// newVerifyEnv is the environment the binary runs the command in.
func newVerifyEnv(base *command.Env) *verifyEnv {
	return &verifyEnv{
		Env: base,

		openHistory: openCloneHistory,
		openSourceGit: func(ctx context.Context, dir string) (sourcechain.Git, error) {
			return sourcechain.Open(ctx, dir)
		},
		newPinTags: func(log func(string, ...any)) (assert.TagResolver, func() error) {
			s := base.NewGitSession(gitfetch.Want{Tags: true, Shallow: true}, log)

			return &checkedTags{s: s}, s.Close
		},
		newStatementReader: func() oci.StatementReader { return oci.Client{} },
	}
}
