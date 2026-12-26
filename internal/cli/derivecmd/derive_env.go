package derivecmd

import (
	"context"
	"debug/buildinfo"

	"github.com/monumental-archive/stele/internal/cargo"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/npm"
)

// deriveEnv is what `stele derive` is handed.
type deriveEnv struct {
	*command.Env

	// openDeriveGit opens the clone a release is derived from.
	openDeriveGit func(ctx context.Context, dir string) (deriveHistory, error)
	// openFactsGit opens the released checkout.
	openFactsGit func(ctx context.Context, dir string) (factsHistory, error)
	// newClient builds the forge client for the reads gh.Forge does not
	// carry: a release by its tag, and the rules in force. Concrete,
	// because the live client is both a gh.Forge and a gh.RulesReader
	// and a capture wraps the one to record the other.
	newClient func() *gh.Client
	// newMetaClient is newClient for the forge at serverURL, the one the
	// caller's facts name: a client pinned to github.com would fold a
	// stranger's licence and description into a release's signed
	// annotations.
	newMetaClient func(serverURL string) *gh.Client
	// newDependencyGraph builds the read of the forge's dependency-graph
	// export.
	newDependencyGraph func() dependencyGraph
	// trackedManifests answers which dependency manifests the tree's
	// index tracks.
	trackedManifests func(ctx context.Context, tree string) ([]string, error)
	// readBinary reads a shipped binary's embedded build info.
	readBinary func(path string) (*buildinfo.BuildInfo, error)
	// newCargoResolver and newNpmResolver build the toolchains a
	// package's closure is resolved through.
	newCargoResolver func() cargo.Resolver
	newNpmResolver   func() npm.Resolver
}

// newDeriveEnv is the environment the binary runs the command in.
func newDeriveEnv(base *command.Env) *deriveEnv {
	return &deriveEnv{
		Env: base,

		openDeriveGit: func(ctx context.Context, dir string) (deriveHistory, error) {
			return gitrepo.Open(ctx, dir)
		},
		openFactsGit: func(ctx context.Context, dir string) (factsHistory, error) {
			return gitrepo.Open(ctx, dir)
		},
		newClient:          func() *gh.Client { return gh.New(base.ForgeToken()) },
		newMetaClient:      func(serverURL string) *gh.Client { return gh.NewForServer(serverURL, base.ForgeToken()) },
		newDependencyGraph: func() dependencyGraph { return gh.New(base.ForgeToken()) },
		trackedManifests:   readTrackedManifests,
		readBinary:         buildinfo.ReadFile,
		newCargoResolver:   func() cargo.Resolver { return cargo.Runner{} },
		newNpmResolver:     func() npm.Resolver { return npm.Runner{} },
	}
}
