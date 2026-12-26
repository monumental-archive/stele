// Package clitest is what the tests of two commands use: an environment
// that reaches nothing, a way to run a command line in one, stand-ins
// for what a command is handed, and the policy documents it reads.
//
// It fences the constructors command.Env holds and no others: a command
// fences its own in its own tests.
package clitest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/oci"
	"github.com/monumental-archive/stele/internal/osv"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// ErrNoNetwork is what everything NewEnv fences refuses with.
var ErrNoNetwork = errors.New("the gate does not reach the network")

// NewEnv is an environment that reads no variable of the process and
// reaches no forge, no store, no registry, no scanner, no TUF instance
// and no git remote: each constructor of one hands out something that
// refuses. A test sets the fields its command is to be handed.
func NewEnv(tb testing.TB) *command.Env {
	tb.Helper()

	e := command.NewEnv(io.Discard, io.Discard, func(string) string { return "" })

	e.ResolveTrustedRoot = resolveFile
	e.NewStore = func(bool) verify.Store { return ScriptedStore{Err: ErrNoNetwork} }
	e.NewForge = func() gh.Forge { return NoForge() }
	e.NewOCIReader = func() oci.Reader { return ScriptedOCI{ResolveErr: ErrNoNetwork, IndexErr: ErrNoNetwork} }
	e.NewScanner = func() osv.Scanner { return noScanner{} }
	e.NewGitSession = GitRemotes(tb, nil)

	return e
}

// NoForge is the live forge client with no way out.
func NoForge() *gh.Client {
	c := gh.New("")
	c.HTTP = &http.Client{Transport: noTransport{}}

	return c
}

// noTransport refuses every request.
type noTransport struct{}

func (noTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("%w: %s", ErrNoNetwork, r.URL)
}

// noScanner refuses every scan.
type noScanner struct{}

func (noScanner) Scan(context.Context, []byte) (*osv.Report, error) { return nil, ErrNoNetwork }

// resolveFile resolves a trusted root that is a file, which is just a
// read, and refuses any other, which a TUF instance would be asked for: a test
// that means to fetch one hands its own resolver.
func resolveFile(ctx context.Context, p trust.RootPlan) ([]byte, error) {
	if p.Origin == trust.OriginFile {
		return trust.ResolveRoot(ctx, p)
	}

	return nil, fmt.Errorf("%w: plan %s", ErrNoNetwork, p.Describe())
}

// GitRemotes builds a session over repositories built in the test, by
// owner/repo; any other repository is a remote that is not there, so a
// walk over it could not see its history. No test reaches the network
// through it.
func GitRemotes(
	tb testing.TB, repos map[string]*gittest.Repo,
) func(gitfetch.Want, func(string, ...any)) *gitfetch.Session {
	tb.Helper()

	nowhere := tb.TempDir()

	return func(want gitfetch.Want, log func(string, ...any)) *gitfetch.Session {
		return &gitfetch.Session{
			Remote: func(owner, repo string) string {
				if r, ok := repos[owner+"/"+repo]; ok {
					return r.URL()
				}

				return "file://" + filepath.Join(nowhere, owner, repo)
			},
			Want: want,
			Log:  log,
		}
	}
}

// LeavesNothing holds that run removes every temporary file it makes: the
// repositories a walk fetched above all.
func LeavesNothing(tb testing.TB, run func()) {
	tb.Helper()

	dir := tb.TempDir()
	tb.Setenv("TMPDIR", dir)
	run()

	left, err := os.ReadDir(dir)
	if err != nil {
		tb.Fatalf("what the run left: %v", err)
	}

	if len(left) != 0 {
		tb.Errorf("the run left %v", left)
	}
}

// SnapshotAt opens the recording at dir for the test's life.
func SnapshotAt(tb testing.TB, dir string) gh.Snapshot {
	tb.Helper()

	s, err := gh.OpenSnapshot(dir)
	if err != nil {
		tb.Fatalf("%v", err)
	}

	tb.Cleanup(func() { command.CloseSession(s, tb.Output()) })

	return s
}

// Command declares one command over the environment it is handed.
type Command func(e *command.Env) *command.Node

// RunIn runs one command line of cmd, writing to the two streams given:
// cmd is handed e but for those, so runs over one e do not meet. args
// begin with the command's own name, as they do on the binary's command
// line.
func RunIn(ctx context.Context, e *command.Env, cmd Command, args []string, stdout, stderr io.Writer) int {
	in := *e
	in.Stdout, in.Stderr = stdout, stderr

	return command.Run(ctx, &in, &command.Node{Name: "stele", Subs: []*command.Node{cmd(&in)}}, args)
}

// Ran is how one command line ended: its exit code, and what it wrote to
// each stream.
type Ran struct {
	Code           int
	Stdout, Stderr string
}

// capture runs a command over two streams and keeps what it wrote.
func capture(run func(stdout, stderr io.Writer) int) Ran {
	var stdout, stderr bytes.Buffer

	code := run(&stdout, &stderr)

	return Ran{Code: code, Stdout: stdout.String(), Stderr: stderr.String()}
}

// RanIn is RunIn for a test that reads what the run wrote.
func RanIn(ctx context.Context, e *command.Env, cmd Command, args []string) Ran {
	return capture(func(stdout, stderr io.Writer) int { return RunIn(ctx, e, cmd, args, stdout, stderr) })
}

// Ended is how a command that fails with err ends.
func Ended(ctx context.Context, err error) Ran {
	failing := &command.Node{Run: func(context.Context, []string) error { return err }}

	return capture(func(stdout, stderr io.Writer) int {
		return command.Run(ctx, &command.Env{Stdout: stdout, Stderr: stderr}, failing, nil)
	})
}
