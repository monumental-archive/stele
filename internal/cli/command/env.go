// What a command is handed (stele#592): its output streams, the
// process's variables, and a constructor for each thing two or more
// commands depend on (stele#652). A command embeds it in an environment
// of its own, beside what it alone needs; a test hands both over.

package command

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/oci"
	"github.com/monumental-archive/stele/internal/osv"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// Env is what every command's environment holds.
type Env struct {
	Stdout, Stderr io.Writer

	// Getenv reads one of the process's variables, "" when it is unset.
	Getenv func(name string) string

	// ResolveTrustedRoot obtains the planned root's bytes; one of its
	// two origins reaches the network.
	ResolveTrustedRoot func(context.Context, trust.RootPlan) ([]byte, error)
	// NewBundleVerifier builds the cryptographic verifier from a
	// trusted root.
	NewBundleVerifier func(rootJSON []byte) (verify.BundleVerifier, error)
	// NewStore builds the attestation store; noRetry fails fast.
	NewStore func(noRetry bool) verify.Store
	// NewForge builds the forge client.
	NewForge func() gh.Forge
	// NewAttestor builds the store attestor a first-party base is
	// proved through.
	NewAttestor func(forge gh.Forge, bv verify.BundleVerifier, issuer string) assert.Attestor
	// NewOCIReader builds the registry read of a published image.
	NewOCIReader func() oci.Reader
	// NewScanner builds the advisory scanner.
	NewScanner func() osv.Scanner
	// NewGitSession builds the session a walk reads git objects through.
	NewGitSession func(want gitfetch.Want, log func(string, ...any)) *gitfetch.Session
	// Clock is the instant a measurement, or a statement that is signed,
	// is stamped with.
	Clock func() time.Time
}

// NewEnv is the environment the binary runs in.
func NewEnv(stdout, stderr io.Writer, getenv func(string) string) *Env {
	e := &Env{
		Stdout: stdout,
		Stderr: stderr,
		Getenv: getenv,

		ResolveTrustedRoot: trust.ResolveRoot,
		NewBundleVerifier: func(rootJSON []byte) (verify.BundleVerifier, error) {
			return verify.LoadTrustAdapter(rootJSON)
		},
		NewAttestor: func(forge gh.Forge, bv verify.BundleVerifier, issuer string) assert.Attestor {
			return assert.NewStoreAttestor(forge, bv, issuer)
		},
		NewOCIReader: func() oci.Reader { return oci.Client{} },
		NewScanner:   func() osv.Scanner { return osv.Runner{} },
		Clock:        time.Now,
	}

	e.NewStore = func(noRetry bool) verify.Store { return newStoreClient(e.ForgeToken(), noRetry) }
	e.NewForge = func() gh.Forge { return gh.New(e.ForgeToken()) }
	e.NewGitSession = func(want gitfetch.Want, log func(string, ...any)) *gitfetch.Session {
		return newGitSession(e.ForgeToken(), want, log)
	}

	return e
}

// ForgeToken is the credential every forge read and git fetch carries,
// "" for anonymous reads of public repositories.
func (e *Env) ForgeToken() string {
	return cmp.Or(e.Getenv("GITHUB_TOKEN"), e.Getenv("GH_TOKEN"))
}

// Parse parses one command's flags. A refusal is a usage error, so it is
// written once, where every failure is. Asked for the flags (-h), it
// prints them to stdout and returns flag.ErrHelp, which ends the
// command as answered.
func (e *Env) Parse(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(io.Discard)

	err := fs.Parse(args)
	if err == nil {
		return nil
	}

	if !errors.Is(err, flag.ErrHelp) {
		return UsageOf(fs.Name(), err)
	}

	var text strings.Builder

	fs.SetOutput(&text)
	fs.Usage()

	if _, werr := io.WriteString(e.Stdout, text.String()); werr != nil {
		return AsOutput(fmt.Errorf("write the flags: %w", werr))
	}

	return flag.ErrHelp
}

// Progress is where a run says what it is doing. With --json, stdout
// carries exactly one report document, so progress moves to stderr — a
// consumer parses the stream whole.
func (e *Env) Progress(jsonOut bool) *Latch {
	if jsonOut {
		return NewLatch(e.Stderr)
	}

	return NewLatch(e.Stdout)
}

// EmitReport writes the sealed report (JSON or the human lines) and
// returns its verdict: nil for a PASS, else the failure of its class.
// An interrupted run has no verdict, so it writes none.
func (e *Env) EmitReport(ctx context.Context, rep *report.Report, jsonOut bool) error {
	if err := Interrupted(ctx); err != nil {
		return err
	}

	// The report names the verb that sealed it, so a line in a log
	// says which run it came from. Taking it from the document
	// rather than from a literal is what keeps a second caller from
	// printing another verb's name over its own output.
	verb, _, _ := strings.Cut(rep.Target(), " ")

	if jsonOut {
		if err := rep.Encode(e.Stdout); err != nil {
			return AsOutput(err)
		}
	} else {
		out := NewLatch(e.Stdout)
		findings := rep.Findings()
		for i := range findings {
			out.Logf("%s: %s: %s: %s", verb, findings[i].Subject, findings[i].Assertion, findingLine(&findings[i]))
		}

		out.Logf("%s: %s", verb, rep.Verdict())

		if out.Err != nil {
			return AsOutput(out.Err)
		}
	}

	if rep.Passed() {
		return nil
	}

	if rep.Verdict() == report.VerdictFail {
		return AsRefused(ErrReported)
	}

	// CANNOT_JUDGE — Seal admits no fourth verdict.
	return AsBlind(fmt.Errorf("stele %s: the run could not see enough to judge", verb))
}

// Lines runs one mode that reports key=value lines, or the text it was
// asked for, on stdout.
func (e *Env) Lines(run func(out *Latch) error) error {
	out := NewLatch(e.Stdout)

	return out.Outcome(run(out))
}

// Document runs one mode that writes its own document, and decides who
// owns stdout. When the document is going there (no --out), progress
// moves to stderr: a caller piping the payload into a job output must
// receive the payload and nothing else, and a progress line in the
// middle of a JSON document is a corruption that only shows up in
// production. When the document has a file of its own, progress keeps
// stdout.
func (e *Env) Document(docPath string, run func(doc io.Writer, log *Latch) error) error {
	out := e.Progress(docPath == "")

	return out.Outcome(run(e.Stdout, out))
}

// findingLine renders one finding's substance for the human stream.
func findingLine(f *report.Finding) string {
	if f.Expected != "" || f.Actual != "" {
		return fmt.Sprintf("%s (expected %q, actual %q)", f.Detail, f.Expected, f.Actual)
	}

	return f.Detail
}
