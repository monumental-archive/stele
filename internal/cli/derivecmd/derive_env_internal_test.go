package derivecmd

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gittest"
)

// newDeriveTestEnv is a derive environment that reaches no forge: each
// constructor of a client of one hands out clitest's.
func newDeriveTestEnv(t *testing.T) *deriveEnv {
	t.Helper()

	e := newDeriveEnv(clitest.NewEnv(t))
	e.newClient = clitest.NoForge
	e.newMetaClient = func(string) *gh.Client { return clitest.NoForge() }
	e.newDependencyGraph = func() dependencyGraph { return clitest.NoForge() }

	return e
}

// over declares the command over e, with base for what every command is
// handed.
func (e *deriveEnv) over(base *command.Env) *command.Node {
	in := *e
	in.Env = base

	return deriveCommand(&in)
}

// run runs one `stele derive` command line in e, writing to the two streams
// given.
func (e *deriveEnv) run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return clitest.RunIn(ctx, e.Env, e.over, args, stdout, stderr)
}

// ran is run for a test that reads what the run wrote.
func (e *deriveEnv) ran(t *testing.T, args []string) clitest.Ran {
	t.Helper()

	return clitest.RanIn(t.Context(), e.Env, e.over, args)
}

// sweep fails each write the command line makes, in turn.
func (e *deriveEnv) sweep(t *testing.T, args []string) {
	t.Helper()

	clitest.SweepIn(t, e.Env, e.over, args)
}

// TestNewDeriveTestEnvReachesNothing: each forge client an unscripted
// derive could read through refuses.
func TestNewDeriveTestEnvReachesNothing(t *testing.T) {
	t.Parallel()

	e := newDeriveTestEnv(t)

	for name, client := range map[string]dependencyGraph{
		"the forge": e.newClient(), "another forge": e.newMetaClient("https://forge.example"),
		"the dependency graph": e.newDependencyGraph(),
	} {
		if _, err := client.DependencyGraphSBOM(t.Context(), "acme", "widget"); !errors.Is(err, clitest.ErrNoNetwork) {
			t.Errorf("%s: %v, want %q", name, err, clitest.ErrNoNetwork)
		}
	}
}

// TestDeriveReadsEachForgeAsTheCaller: the token the run was handed goes
// to every forge client a derive reads through. An anonymous client does
// not fail loudly, it degrades into rate-limited reads that surface much
// later as an unjudgeable population.
func TestDeriveReadsEachForgeAsTheCaller(t *testing.T) {
	t.Parallel()

	base := command.NewEnv(io.Discard, io.Discard, func(name string) string { return "the " + name })
	e := newDeriveEnv(base)

	graph, ok := e.newDependencyGraph().(*gh.Client)
	if !ok {
		t.Fatal("the dependency graph is not read through the forge client")
	}

	for name, client := range map[string]*gh.Client{
		"newClient": e.newClient(), "newMetaClient": e.newMetaClient("https://github.example"), "newDependencyGraph": graph,
	} {
		if client.Token != "the GITHUB_TOKEN" {
			t.Errorf("%s's token = %q, want the run's", name, client.Token)
		}
	}
}

// TestTheDeriveOpenersReadRealRepositories: the clone a release is
// derived from and the released checkout are opened through the same git
// boundary every other verb uses, so a directory that is not a
// repository refuses here rather than producing a release, or facts,
// about nothing.
func TestTheDeriveOpenersReadRealRepositories(t *testing.T) {
	t.Parallel()

	e := newDeriveTestEnv(t)

	for name, open := range map[string]func(dir string) error{
		"openDeriveGit": func(dir string) error {
			_, err := e.openDeriveGit(t.Context(), dir)

			return err
		},
		"openFactsGit": func(dir string) error {
			_, err := e.openFactsGit(t.Context(), dir)

			return err
		},
	} {
		if err := open(gittest.New(t).Dir); err != nil {
			t.Errorf("%s over a real clone = %v", name, err)
		}

		if err := open(t.TempDir()); err == nil {
			t.Errorf("%s accepted a directory git does not recognise", name)
		}
	}
}

func TestDeriveHelp(t *testing.T) {
	t.Parallel()

	clitest.Help(t, newDeriveEnv(clitest.NewEnv(t)).over, filepath.Join("testdata", "derive-help"))
}
