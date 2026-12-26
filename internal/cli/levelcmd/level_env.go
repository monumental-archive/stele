package levelcmd

import (
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/pkgtime"
)

// levelEnv is what `stele level` is handed.
type levelEnv struct {
	*command.Env

	// newPkgTime builds the resolver of a dependency's publication time.
	newPkgTime func() pkgtime.Resolver
}

// newLevelEnv is the environment the binary runs the command in.
func newLevelEnv(base *command.Env) *levelEnv {
	return &levelEnv{Env: base, newPkgTime: func() pkgtime.Resolver { return pkgtime.New() }}
}
