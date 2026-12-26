package command_test

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/ghstore"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/oci"
	"github.com/monumental-archive/stele/internal/osv"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/trust"
)

// TestNewEnvHoldsTheLiveImplementations: the environment the binary runs
// in must be the production one. A field left nil would panic on its
// first use, and one pointing at a test double would ship a binary that
// judges nothing, all of it looking like a clean run.
func TestNewEnvHoldsTheLiveImplementations(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	e := command.NewEnv(&stdout, &stderr, none)

	if e.Stdout != &stdout || e.Stderr != &stderr {
		t.Error("the environment does not write to the streams it was given")
	}

	if _, ok := e.NewOCIReader().(oci.Client); !ok {
		t.Errorf("NewOCIReader = %T, want the live registry client", e.NewOCIReader())
	}

	if _, ok := e.NewScanner().(osv.Runner); !ok {
		t.Errorf("NewScanner = %T, want the osv-scanner runner", e.NewScanner())
	}

	want := assert.NewStoreAttestor(clitest.NoForge(), clitest.ScriptedBV{}, "https://issuer.example")
	if got := e.NewAttestor(clitest.NoForge(), clitest.ScriptedBV{}, "https://issuer.example"); reflect.TypeOf(got) !=
		reflect.TypeOf(want) {
		t.Errorf("NewAttestor = %T, want the store's own", got)
	}

	if since := time.Since(e.Clock()); since < 0 || since > time.Minute {
		t.Errorf("the clock is %s behind", since)
	}

	if _, err := e.NewBundleVerifier([]byte("not json")); err == nil || !strings.HasPrefix(err.Error(), "trusted root: ") {
		t.Errorf("NewBundleVerifier(junk) = %v, want the trust adapter's refusal", err)
	}

	plan := trust.RootPlan{Origin: trust.OriginFile, File: place(t, "root.json", "the bytes")}
	if got, err := e.ResolveTrustedRoot(t.Context(), plan); err != nil || string(got) != "the bytes" {
		t.Errorf("ResolveTrustedRoot = %q, %v, want the file's bytes", got, err)
	}
}

// TestEveryClientCarriesTheRunsToken. GITHUB_TOKEN is what a workflow
// gets for free; GH_TOKEN is what the CLI and a developer's shell set.
// Every client accepts either, and prefers the first where both are
// present — an anonymous client does not fail loudly, it degrades into
// rate-limited reads that surface much later as an unjudgeable
// population.
func TestEveryClientCarriesTheRunsToken(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		vars map[string]string
		want string
	}{
		{"the workflow's spelling", map[string]string{"GITHUB_TOKEN": "primary"}, "primary"},
		{"the shell's spelling", map[string]string{"GH_TOKEN": "secondary"}, "secondary"},
		{"both, the workflow's wins", map[string]string{"GITHUB_TOKEN": "primary", "GH_TOKEN": "secondary"}, "primary"},
		{"neither, which is anonymous", nil, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := command.NewEnv(io.Discard, io.Discard, func(name string) string { return tt.vars[name] })

			store, ok := e.NewStore(false).(*ghstore.Client)
			if !ok {
				t.Fatalf("NewStore = %T, want the API client", e.NewStore(false))
			}

			forge, ok := e.NewForge().(*gh.Client)
			if !ok {
				t.Fatalf("NewForge = %T, want the API client", e.NewForge())
			}

			session := e.NewGitSession(gitfetch.Want{}, nil)

			got := []string{e.ForgeToken(), store.Token, forge.Token, session.Token}
			if want := slices.Repeat([]string{tt.want}, len(got)); !slices.Equal(got, want) {
				t.Errorf("the run's, the store's, the forge's and git's tokens = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestNoRetryIsOneLook: auditing history fails fast, and nothing else
// does.
func TestNoRetryIsOneLook(t *testing.T) {
	t.Parallel()

	e := command.NewEnv(io.Discard, io.Discard, none)

	for noRetry, want := range map[bool]int{false: ghstore.DefaultAttempts, true: 1} {
		c, ok := e.NewStore(noRetry).(*ghstore.Client)
		if !ok || c.Attempts != want {
			t.Errorf("NewStore(%v) = %+v, want %d attempt(s)", noRetry, c, want)
		}
	}
}

// TestTheGitSessionReachesTheForgeServer pins what ships: a repository
// is fetched from the forge server the forge reads go to, and the
// session wants and says what it was asked to.
func TestTheGitSessionReachesTheForgeServer(t *testing.T) {
	t.Parallel()

	said := ""
	s := command.NewEnv(io.Discard, io.Discard, none).NewGitSession(gitfetch.Want{Tags: true},
		func(format string, _ ...any) { said = format })

	if got := s.Remote("acme", "widget"); got != "https://github.com/acme/widget.git" {
		t.Errorf("Remote = %s", got)
	}

	s.Log("heard")

	if !s.Want.Tags || said != "heard" {
		t.Errorf("the session wants %+v and logged %q", s.Want, said)
	}
}

// ends runs a command that writes through the environment it is handed.
func ends(ctx context.Context, stdout, stderr io.Writer, run func(ctx context.Context, e *command.Env) error) int {
	e := command.NewEnv(stdout, stderr, none)

	return command.Run(ctx, e, &command.Node{Run: func(ctx context.Context, _ []string) error { return run(ctx, e) }}, nil)
}

// end is how a command is to end, and what it is to have written.
type end struct {
	code           int
	stdout, stderr string
}

// endsAs holds a command to its end, and to failing whole over a stream
// that fails.
func endsAs(t *testing.T, want end, run func(ctx context.Context, e *command.Env) error) {
	t.Helper()

	var stdout, stderr bytes.Buffer

	code := ends(t.Context(), &stdout, &stderr, run)
	if got := (end{code: code, stdout: stdout.String(), stderr: stderr.String()}); got != want {
		t.Errorf("the command ended %+v\nwant %+v", got, want)
	}

	if want.stdout+want.stderr != "" {
		clitest.Sweep(t, func(stdout, stderr io.Writer) int { return ends(t.Context(), stdout, stderr, run) })
	}
}

// TestParse: flags that parse, one that does not, and the flags asked
// for, which is an answer on stdout.
func TestParse(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		args []string
		read string
		want end
	}{
		{name: "a flag it takes", args: []string{"--ox", "heavy"}, read: "heavy"},
		{
			name: "a flag it does not", args: []string{"--conjure"},
			want: end{code: command.ExitUsage, stderr: "stele weigh: flag provided but not defined: -conjure\n"},
		},
		{
			name: "the flags asked for", args: []string{"-h"},
			want: end{stdout: "Usage of stele weigh:\n  -ox string\n    \tthe ox\n"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			read := ""

			// What the flag package would say for itself is not said: a
			// refusal is written once, where every failure is.
			var aside bytes.Buffer

			endsAs(t, tt.want, func(_ context.Context, e *command.Env) error {
				fs := flag.NewFlagSet("stele weigh", flag.ContinueOnError)
				fs.SetOutput(&aside)
				fs.StringVar(&read, "ox", "", "the ox")

				return e.Parse(fs, tt.args)
			})

			if read != tt.read || aside.Len() != 0 {
				t.Errorf("--ox = %q, want %q; the flag set said %q", read, tt.read, aside.String())
			}
		})
	}
}

// TestFlagsThatCannotBePrinted: the refusal says what could not be
// written.
func TestFlagsThatCannotBePrinted(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer

	code := ends(t.Context(), clitest.FailWriter{}, &stderr, func(_ context.Context, e *command.Env) error {
		return e.Parse(flag.NewFlagSet("stele weigh", flag.ContinueOnError), []string{"-h"})
	})
	if want := "write the flags: sink closed\n"; code != command.ExitIO || stderr.String() != want {
		t.Errorf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), command.ExitIO, want)
	}
}

// TestWhereProgressGoes: progress keeps stdout until a document needs it.
func TestWhereProgressGoes(t *testing.T) {
	t.Parallel()

	progress := func(jsonOut bool) func(context.Context, *command.Env) error {
		return func(_ context.Context, e *command.Env) error {
			out := e.Progress(jsonOut)
			out.Logf("weighing")

			return out.Outcome(nil)
		}
	}
	document := func(path string) func(context.Context, *command.Env) error {
		return func(_ context.Context, e *command.Env) error {
			return e.Document(path, func(doc io.Writer, log *command.Latch) error {
				log.Logf("weighing")

				_, log.Err = io.WriteString(doc, "{}")

				return nil
			})
		}
	}

	for _, tt := range []struct {
		name string
		run  func(context.Context, *command.Env) error
		want end
	}{
		{name: "beside a report for people", run: progress(false), want: end{stdout: "weighing\n"}},
		{name: "beside a report document", run: progress(true), want: end{stderr: "weighing\n"}},
		{name: "a document with a file of its own", run: document("doc.json"), want: end{stdout: "weighing\n{}"}},
		{name: "a document on stdout", run: document(""), want: end{stdout: "{}", stderr: "weighing\n"}},
		{
			name: "lines", want: end{code: command.ExitRefused, stdout: "ox=1\n", stderr: "too light\n"},
			run: func(_ context.Context, e *command.Env) error {
				return e.Lines(func(out *command.Latch) error {
					out.Logf("ox=%d", 1)

					return command.AsRefused(errors.New("too light"))
				})
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			code := ends(t.Context(), &stdout, &stderr, tt.run)
			if got := (end{code: code, stdout: stdout.String(), stderr: stderr.String()}); got != tt.want {
				t.Errorf("the command ended %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

// sealed is a report over size releases, with what add records.
func sealed(size int, add func(j *report.Journal)) *report.Report {
	j := report.NewJournal()
	add(j)

	return report.Seal("verify release", "acme/widget", report.PopulationFromEvidence(size, "releases"), j,
		report.NoCanary(), report.NoJudgedSet())
}

// TestEmitReport: each verdict's lines and exit code, for a person and
// as a document, and each write of either held.
func TestEmitReport(t *testing.T) {
	t.Parallel()

	pass := sealed(1, func(*report.Journal) {})
	fail := sealed(1, func(j *report.Journal) {
		j.Check("acme/widget", "shipped").Diverged("it did not")
		j.Check("acme/widget", "digest").DivergedFrom("a", "", "it moved")
		j.Check("acme/widget", "level").DivergedFrom("", "b", "it was given one")
		j.Check("acme/widget", "size").DivergedFrom("1", "2", "it grew")
	})
	blind := sealed(0, func(*report.Journal) {})

	document := func(rep *report.Report) string {
		var doc bytes.Buffer
		if err := rep.Encode(&doc); err != nil {
			t.Fatal(err)
		}

		return doc.String()
	}

	const cannot = "stele verify: the run could not see enough to judge\n"

	for _, tt := range []struct {
		name string
		rep  *report.Report
		text end
	}{
		{"a pass", pass, end{stdout: "verify: PASS\n"}},
		{"a failure", fail, end{
			code: command.ExitRefused,
			stdout: "verify: acme/widget: shipped: it did not\n" +
				"verify: acme/widget: digest: it moved (expected \"a\", actual \"\")\n" +
				"verify: acme/widget: level: it was given one (expected \"\", actual \"b\")\n" +
				"verify: acme/widget: size: it grew (expected \"1\", actual \"2\")\n" +
				"verify: FAIL\n",
		}},
		{"nothing to judge", blind, end{code: command.ExitBlind, stdout: "verify: CANNOT_JUDGE\n", stderr: cannot}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			endsAs(t, tt.text, func(ctx context.Context, e *command.Env) error { return e.EmitReport(ctx, tt.rep, false) })
			endsAs(t, end{code: tt.text.code, stdout: document(tt.rep), stderr: tt.text.stderr},
				func(ctx context.Context, e *command.Env) error { return e.EmitReport(ctx, tt.rep, true) })
		})
	}

	t.Run("an interrupted run", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		var stdout, stderr bytes.Buffer

		code := ends(ctx, &stdout, &stderr,
			func(ctx context.Context, e *command.Env) error { return e.EmitReport(ctx, fail, true) })
		if code != command.ExitBlind || stdout.Len() != 0 {
			t.Errorf("exit = %d, stdout %q, want %d and no report", code, stdout.String(), command.ExitBlind)
		}
	})
}
