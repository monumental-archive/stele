package levelcmd

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/pkgtime"
	"github.com/monumental-archive/stele/internal/standin"
)

// TestMain lets the binary serve as its own stand-in scanner
// (internal/standin).
func TestMain(m *testing.M) { os.Exit(standin.Main(m)) }

// over declares the command over e, with base for what every command is
// handed.
func (e *levelEnv) over(base *command.Env) *command.Node {
	in := *e
	in.Env = base

	return levelCommand(&in)
}

// run runs one `stele level` command line in e, writing to the two streams
// given.
func (e *levelEnv) run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return clitest.RunIn(ctx, e.Env, e.over, args, stdout, stderr)
}

// sweep fails each write the command line makes, in turn.
func (e *levelEnv) sweep(t *testing.T, args []string) {
	t.Helper()

	clitest.SweepIn(t, e.Env, e.over, args)
}

// TestNewLevelEnvResolvesThroughTheRegistries: the publication times a
// level is dated by come from the live registry client. The proxy is the
// registry pkgtime rests its trust argument on: the same checksummed one
// a Go build already fetches through, never a host this tool introduced.
func TestNewLevelEnvResolvesThroughTheRegistries(t *testing.T) {
	t.Parallel()

	resolver, ok := newLevelEnv(clitest.NewEnv(t)).newPkgTime().(*pkgtime.Client)
	if !ok || resolver.GoProxy != "https://proxy.golang.org" {
		t.Errorf("newPkgTime = %+v, want the registry client over the Go proxy", resolver)
	}
}

func TestLevelHelp(t *testing.T) {
	t.Parallel()

	clitest.Help(t, newLevelEnv(clitest.NewEnv(t)).over, filepath.Join("testdata", "level-help"))
}
