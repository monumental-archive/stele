// How a command's failure becomes its exit code and its one line
// (stele#592).

package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/verify"
)

// sealedFail is a report whose verdict is FAIL.
func sealedFail() *report.Report {
	j := report.NewJournal()
	j.Check("acme/widget", "shipped").Diverged("it did not")

	return report.Seal("verify release", "acme/widget", report.PopulationFromEvidence(1, "releases"), j,
		report.NoCanary(), report.NoJudgedSet())
}

func TestExitCodeOfEachErrorClass(t *testing.T) {
	t.Parallel()

	said := errors.New("the words")
	fails := func(err error) func(context.Context, *env) error {
		return func(context.Context, *env) error { return err }
	}

	for _, tt := range []struct {
		name        string
		interrupted bool
		fail        func(ctx context.Context, e *env) error
		want        int
		stderr      string
		reports     bool
	}{
		{name: "nil", fail: fails(nil), want: exitOK},
		{name: "usage", fail: fails(asUsage(said)), want: exitUsage, stderr: "the words\n"},
		{
			name: "usage, naming its command", fail: fails(usageOf("stele weigh", said)), want: exitUsage,
			stderr: "stele weigh: the words\n",
		},
		{name: "refused", fail: fails(asRefused(said)), want: exitRefused, stderr: "the words\n"},
		{name: "blind", fail: fails(asBlind(said)), want: exitBlind, stderr: "the words\n"},
		{name: "output", fail: fails(asOutput(said)), want: exitIO, stderr: "the words\n"},
		{name: "no class", fail: fails(said), want: exitRefused, stderr: "the words\n"},
		{
			name: "a class under more words", fail: fails(fmt.Errorf("in all: %w", asBlind(said))), want: exitBlind,
			stderr: "in all: the words\n",
		},
		{name: "the flags were asked for", fail: fails(flag.ErrHelp), want: exitOK},
		{
			name: "a report that failed says so itself", want: exitRefused, reports: true,
			fail: func(ctx context.Context, e *env) error { return e.emitReport(ctx, sealedFail(), true) },
		},
		{
			name: "a cancelled context", interrupted: true, want: exitBlind,
			fail:   func(ctx context.Context, e *env) error { return e.emitReport(ctx, sealedFail(), true) },
			stderr: "stele: interrupted before the run could finish\n",
		},
		{
			name: "a cancelled context, whatever the error's class", interrupted: true, want: exitBlind,
			fail: fails(asRefused(said)), stderr: "stele: interrupted before the run could finish\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			if tt.interrupted {
				cancel()
			}

			var stdout, stderr bytes.Buffer

			e := newEnv(&stdout, &stderr)

			if got := conclude(ctx, &stderr, tt.fail(ctx, e)); got != tt.want {
				t.Errorf("exit = %d, want %d", got, tt.want)
			}

			if stderr.String() != tt.stderr {
				t.Errorf("stderr = %q, want %q", stderr.String(), tt.stderr)
			}

			if (stdout.Len() > 0) != tt.reports {
				t.Errorf("stdout = %q, want a report: %v", stdout.String(), tt.reports)
			}
		})
	}
}

// TestAFailureThatCannotBeWritten: whatever failed, not being able to
// say so is the answer.
func TestAFailureThatCannotBeWritten(t *testing.T) {
	t.Parallel()

	if got := conclude(t.Context(), failWriterI{}, asUsage(errors.New("the words"))); got != exitIO {
		t.Errorf("exit = %d, want %d", got, exitIO)
	}
}

// TestAVerifyThatCannotWriteItsOutputSaysWhy: the exit code says the
// output failed, and the one line says how.
func TestAVerifyThatCannotWriteItsOutputSaysWhy(t *testing.T) {
	t.Parallel()

	px := files(t)
	e := newTestEnv(t)
	e.newBundleVerifier = func([]byte) (verify.BundleVerifier, error) {
		return scriptedBV{payload: []byte(vsaStatement)}, nil
	}
	e.newStore = func(bool) verify.Store { return scriptedStore{} }

	var stderr bytes.Buffer

	code := runIn(t, e, []string{
		"verify", "vsa", "--policy", px.policy, "--trusted-root", px.root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	}, failWriterI{}, &stderr)
	if code != exitIO || stderr.String() != "sink closed\n" {
		t.Fatalf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), exitIO, "sink closed\n")
	}
}

// interruptingStore is a store the run is interrupted while reading.
type interruptingStore struct{ interrupt context.CancelFunc }

func (s interruptingStore) Bundles(ctx context.Context, _, _ string) ([]verify.StoredBundle, error) {
	s.interrupt()

	return nil, fmt.Errorf("reading the store: %w", ctx.Err())
}

// TestAnInterruptedVerifySealsNoVerdict: the store it could not finish
// reading is not evidence that failed.
func TestAnInterruptedVerifySealsNoVerdict(t *testing.T) {
	t.Parallel()

	px := files(t)
	ctx, cancel := context.WithCancel(t.Context())

	var stdout, stderr bytes.Buffer

	e := newEnv(&stdout, &stderr)
	e.newBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return scriptedBV{}, nil }
	e.newStore = func(bool) verify.Store { return interruptingStore{interrupt: cancel} }

	code := run(ctx, e, []string{
		"verify", "vsa", "--json", "--policy", px.policy, "--trusted-root", px.root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	})
	if code != exitBlind || stdout.Len() != 0 {
		t.Fatalf("run = %d, stdout %q, want %d and no report", code, stdout.String(), exitBlind)
	}

	if !strings.HasSuffix(stderr.String(), "stele: interrupted before the run could finish\n") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

// TestADeriveThatCannotWriteItsOutputSaysWhy: over each way a derive
// mode writes, lines and documents alike.
func TestADeriveThatCannotWriteItsOutputSaysWhy(t *testing.T) {
	t.Parallel()

	history := newTestEnv(t)
	withHistory(history, releaseHistory(), nil)

	missing := filepath.Join(t.TempDir(), "absent", "population.json")

	for _, tt := range []struct {
		name   string
		e      *env
		args   []string
		stdout io.Writer
		stderr string
	}{
		{
			name: "lines", e: history, args: []string{"derive", "version", "--git-dir", "."},
			stdout: failWriterI{}, stderr: "sink closed\n",
		},
		{
			name: "a document", e: newTestEnv(t), stdout: failWriterI{},
			args: []string{"derive", "classes", "--policy", classesPolicy(t), "--classes", "firmware"},
			stderr: "derive: classes: the evidence declares firmware\n" +
				"sink closed\n",
		},
		{
			name: "the population", e: popEnv(t, popOrg()), stdout: failWriterI{},
			args:   []string{"derive", "population", "--policy", popPolicy(t, popRoster), "--org", "acme"},
			stderr: "jsonx: encode: sink closed\n",
		},
		{
			name: "the population's file", e: popEnv(t, popOrg()), stdout: io.Discard,
			args: []string{
				"derive", "population", "--policy", popPolicy(t, popRoster), "--org", "acme", "--out", missing,
			},
			stderr: "derive population: derive: open " + missing + ": no such file or directory\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stderr bytes.Buffer

			if code := runIn(t, tt.e, tt.args, tt.stdout, &stderr); code != exitIO || stderr.String() != tt.stderr {
				t.Fatalf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), exitIO, tt.stderr)
			}
		})
	}
}

// interruptingHistory is a history the run is interrupted while reading.
type interruptingHistory struct {
	stubHistory

	interrupt context.CancelFunc
}

func (h *interruptingHistory) Tags(ctx context.Context, _ string) ([]string, error) {
	h.interrupt()

	return nil, fmt.Errorf("reading the tags: %w", ctx.Err())
}

// interruptingForge is a forge the run is interrupted while listing.
type interruptingForge struct {
	storeForge

	interrupt context.CancelFunc
}

func (f *interruptingForge) ListRepos(ctx context.Context, _ string) ([]gh.Repo, error) {
	f.interrupt()

	return nil, fmt.Errorf("listing: %w", ctx.Err())
}

// interruptingScanner is a scanner the run is interrupted while waiting
// for.
type interruptingScanner struct{ interrupt context.CancelFunc }

func (s interruptingScanner) Scan(ctx context.Context, _ []byte) ([]byte, error) {
	s.interrupt()

	return nil, fmt.Errorf("scanning: %w", ctx.Err())
}

// TestAnInterruptedDeriveWritesNoDocument: what it could not finish
// reading is not a refusal, and a plan whose refusals are the interrupt
// is not written.
func TestAnInterruptedDeriveWritesNoDocument(t *testing.T) {
	t.Parallel()

	snap, vexPolicy, decision := vexSubjectsSnapshot(t)

	for _, tt := range []struct {
		name string
		args []string
		arm  func(e *env, interrupt context.CancelFunc)
	}{
		{
			name: "a history", args: []string{"derive", "release-plan", "--git-dir", "."},
			arm: func(e *env, interrupt context.CancelFunc) {
				withHistory(e, &interruptingHistory{interrupt: interrupt}, nil)
			},
		},
		{
			name: "a listing",
			args: []string{"derive", "population", "--policy", popPolicy(t, popRoster), "--org", "acme"},
			arm: func(e *env, interrupt context.CancelFunc) {
				e.newForge = func() gh.Forge { return &interruptingForge{interrupt: interrupt} }
			},
		},
		{
			name: "a plan of several decisions",
			args: []string{
				"derive", "vex-subjects", "--org", "acme", "--policy", vexPolicy,
				"--decision", decision, "--snapshot", snap,
			},
			arm: func(e *env, interrupt context.CancelFunc) { withScanner(e, interruptingScanner{interrupt: interrupt}) },
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			var stdout, stderr bytes.Buffer

			e := newTestEnv(t)
			e.stdout, e.stderr = &stdout, &stderr
			tt.arm(e, cancel)

			if code := run(ctx, e, tt.args); code != exitBlind || stdout.Len() != 0 {
				t.Fatalf("run = %d, stdout %q, want %d and no document", code, stdout.String(), exitBlind)
			}

			if !strings.HasSuffix(stderr.String(), "stele: interrupted before the run could finish\n") {
				t.Fatalf("stderr = %q", stderr.String())
			}
		})
	}
}

// TestACommandOfTheOldForm: it answers with its own exit code, and an
// interrupt ends the wait for one that does not.
func TestACommandOfTheOldForm(t *testing.T) {
	t.Parallel()

	t.Run("it finishes", func(t *testing.T) {
		t.Parallel()

		c := &call{args: []string{"a"}, oldRun: func(args []string, stdout, _ io.Writer) int {
			if _, err := io.WriteString(stdout, args[0]); err != nil {
				return exitIO
			}

			return exitRefused
		}}

		var stdout, stderr bytes.Buffer

		if code := c.runOld(t.Context(), newEnv(&stdout, &stderr)); code != exitRefused || stdout.String() != "a" {
			t.Fatalf("runOld = %d, stdout %q", code, stdout.String())
		}
	})

	t.Run("it finishes, told its name", func(t *testing.T) {
		t.Parallel()

		c := &call{name: "ox", args: []string{"a"}, oldNamed: func(name string, args []string, stdout, _ io.Writer) int {
			if _, err := io.WriteString(stdout, name+" "+args[0]); err != nil {
				return exitIO
			}

			return exitRefused
		}}

		var stdout, stderr bytes.Buffer

		if code := c.runOld(t.Context(), newEnv(&stdout, &stderr)); code != exitRefused || stdout.String() != "ox a" {
			t.Fatalf("runOld = %d, stdout %q", code, stdout.String())
		}
	})

	t.Run("it is interrupted", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(t.Context())
		release := make(chan struct{})

		defer close(release)

		c := &call{oldRun: func([]string, io.Writer, io.Writer) int {
			cancel()
			<-release

			return exitOK
		}}

		var stderr bytes.Buffer

		if code := c.runOld(ctx, newEnv(io.Discard, &stderr)); code != exitBlind ||
			stderr.String() != "stele: interrupted before the run could finish\n" {
			t.Fatalf("runOld = %d, stderr %q", code, stderr.String())
		}
	})
}

// flagCommands is every command that parses flags, of the verbs handed
// an env: the verb and the name under it, or the verb alone where it
// takes flags itself.
func flagCommands() [][]string {
	var out [][]string

	for _, verb := range []*command{verifyCommand(), deriveCommand(), assertCommand(), levelCommand()} {
		for _, name := range verb.names() {
			out = append(out, []string{verb.name, name})
		}

		if verb.flags != nil {
			out = append(out, []string{verb.name})
		}
	}

	return out
}

// TestAskingForTheFlags: -h is a question, answered on stdout.
func TestAskingForTheFlags(t *testing.T) {
	t.Parallel()

	for _, command := range flagCommands() {
		name := strings.Join(command, " ")
		args := append(slices.Clone(command), "-h")

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			code := runIn(t, newTestEnv(t), args, &stdout, &stderr)
			if code != exitOK || stderr.Len() != 0 {
				t.Fatalf("exit = %d, stderr %q, want %d and nothing", code, stderr.String(), exitOK)
			}

			if !strings.HasPrefix(stdout.String(), "Usage of stele "+name+":\n  -") {
				t.Fatalf("stdout = %q, want the command's flags", stdout.String())
			}

			if code := runIn(t, newTestEnv(t), args, failWriterI{}, io.Discard); code != exitIO {
				t.Fatalf("exit = %d with nowhere to print, want %d", code, exitIO)
			}
		})
	}
}

// TestAWrongFlagIsOneLine: the refusal, once, naming the command.
func TestAWrongFlagIsOneLine(t *testing.T) {
	t.Parallel()

	for _, command := range flagCommands() {
		name := strings.Join(command, " ")
		args := append(slices.Clone(command), "--conjure")

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			code := runIn(t, newTestEnv(t), args, &stdout, &stderr)
			want := "stele " + name + ": flag provided but not defined: -conjure\n"

			if code != exitUsage || stderr.String() != want || stdout.Len() != 0 {
				t.Fatalf("exit = %d, stdout %q, stderr %q, want %d and %q",
					code, stdout.String(), stderr.String(), exitUsage, want)
			}
		})
	}
}

// TestAnAssertThatCannotWriteItsOutputSaysWhy: a run that judged and
// could not say so names the write that failed, whichever way it ends.
func TestAnAssertThatCannotWriteItsOutputSaysWhy(t *testing.T) {
	t.Parallel()

	snap, policy := evidenceSnapshot(t)
	plansPolicy, plan := writePlansFixtures(t, `[{"class": "wasm-npm", "doc": "sbom-npm-lab-wasm"}]`)
	permissions, root := permissionsCheckout(t, permissionsCLIGrantingCaller)
	pub := newPubFixture(t)

	for _, tt := range []struct {
		name string
		args []string
	}{
		{"evidence", []string{"--org", "acme", "--policy", policy, "--snapshot", snap}},
		{"plans", []string{"--policy", plansPolicy, "--classes", "wasm-npm", "--machinery-version", "1.43.0", plan}},
		{"permissions", []string{"--policy", permissions, "--tree", root, "--callers", root}},
		{"inventory", []string{plan}},
		{"published", []string{"--policy", pub.policy, "--repo", "acme/widget", "--subjects", pub.subjects, "--rehearsal"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stderr bytes.Buffer

			code := runIn(t, newTestEnv(t), append([]string{"assert", tt.name}, tt.args...), failWriterI{}, &stderr)
			if code != exitIO || stderr.String() != "sink closed\n" {
				t.Fatalf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), exitIO, "sink closed\n")
			}
		})
	}
}

// TestFailedOutputWriteSaysWhy: a document that could not be placed is
// an output failure naming the flag and the path it was given.
func TestFailedOutputWriteSaysWhy(t *testing.T) {
	policy, plan := writePlansFixtures(t, `[{"class": "wasm-npm", "doc": "sbom-npm-lab-wasm"}]`)
	pub := newPubFixture(t)
	path := filepath.Join(t.TempDir(), "no-such-dir", "document.json")

	for _, tt := range []struct {
		name, flag string
		args       []string
	}{
		{"level's shield", "--shield", []string{"level", "source", "--repo", "acme/widget"}},
		{"the judged plan set", "--out", []string{
			"assert", "plans", "--policy", policy, "--classes", "wasm-npm", "--machinery-version", "1.43.0",
		}},
		{"the proven manifest", "--out", []string{
			"assert", "published", "--policy", pub.policy, "--repo", "acme/widget", "--subjects", pub.subjects,
			"--package", ".tgz=@acme/widget@1.0.0",
		}},
		{"a rehearsed manifest", "--out", []string{
			"assert", "published", "--policy", pub.policy, "--repo", "acme/widget", "--subjects", pub.subjects,
			"--rehearsal",
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := levelEnv(t, &levelForge{}, nil)
			liveStores().serve(e)

			args := append(slices.Clone(tt.args), tt.flag, path)
			if tt.args[1] == targetPlans {
				args = append(args, plan)
			}

			var stdout, stderr bytes.Buffer

			code := runIn(t, e, args, &stdout, &stderr)
			want := tt.flag + ": open " + path + ": no such file or directory\n"

			if code != exitIO || stderr.String() != want {
				t.Fatalf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), exitIO, want)
			}
		})
	}
}

// TestAnUnreadableDecisionNamesTheTargetThatReadIt: the two targets that
// join against the VEX decisions share the loader and not each other's
// name.
func TestAnUnreadableDecisionNamesTheTargetThatReadIt(t *testing.T) {
	t.Parallel()

	_, policy, _ := blastSnapshot(t)

	vex := t.TempDir()
	if err := os.Symlink(filepath.Join(vex, "gone"), filepath.Join(vex, "acme.openvex.json")); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		target string
		args   []string
	}{
		{"advisories", []string{"--scan", "unread.json", "--subject", "acme/widget"}},
		{"blast-radius", []string{"--org", "acme", "--policy", policy}},
	} {
		t.Run(tt.target, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			args := append([]string{"assert", tt.target, "--vex", vex}, tt.args...)
			code := runIn(t, newTestEnv(t), args, &stdout, &stderr)
			want := "stele assert " + tt.target + ": vex decisions: open " + vex +
				"/acme.openvex.json: no such file or directory\n"

			if code != exitUsage || stderr.String() != want || stdout.Len() != 0 {
				t.Fatalf("exit = %d, stdout %q, stderr %q, want %d and %q",
					code, stdout.String(), stderr.String(), exitUsage, want)
			}
		})
	}
}

// TestARefusedAssertSaysWhyOnce: a run that could not judge says why and
// that it could not, on stderr and in one piece, whether its report is
// read by a person or a program. The report carries the cause too.
func TestARefusedAssertSaysWhyOnce(t *testing.T) {
	setImageFactsEnv(t, `{"rev": "abc"}`)

	for _, tt := range []struct {
		name string
		args []string
	}{
		{"as text", []string{"assert", "image-facts"}},
		{"as a document", []string{"assert", "image-facts", "--json"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.pulls(scriptedOCI{indexErr: errors.New("registry torn")})

			var (
				stdout bytes.Buffer
				stderr writes
			)

			code := runIn(t, e, tt.args, &stdout, &stderr)
			want := writes{"assert: registry torn\nstele assert: the run could not see enough to judge\n"}

			if code != exitBlind || !slices.Equal(stderr, want) || !strings.Contains(stdout.String(), "registry torn") {
				t.Fatalf("exit = %d, stdout %q, stderr %q, want %d and %q",
					code, stdout.String(), stderr, exitBlind, want)
			}
		})
	}
}

// writes is a stream that keeps each write apart.
type writes []string

func (w *writes) Write(p []byte) (int, error) {
	*w = append(*w, string(p))

	return len(p), nil
}

// interruptingSource is a registry and a forge the run is interrupted
// while reading.
type interruptingSource struct {
	storeForge

	interrupt context.CancelFunc
}

func (s *interruptingSource) Index(ctx context.Context, _, _ string) ([]byte, error) {
	s.interrupt()

	return nil, fmt.Errorf("reading the registry: %w", ctx.Err())
}

func (s *interruptingSource) ListRepos(ctx context.Context, _ string) ([]gh.Repo, error) {
	s.interrupt()

	return nil, fmt.Errorf("listing the organisation: %w", ctx.Err())
}

// TestAnInterruptedAssertSealsNoReport: whether the interrupt cut the
// engine's reads, the population's listing or the gathering of what is
// judged, the run says that it was interrupted and nothing else.
func TestAnInterruptedAssertSealsNoReport(t *testing.T) {
	setImageFactsEnv(t, `{"rev": "abc"}`)

	_, blast, vex := blastSnapshot(t)
	permissions, root := permissionsCheckout(t, permissionsCLIGrantingCaller)

	for _, tt := range []struct {
		name string
		args []string
	}{
		{"the engine", []string{"image-facts"}},
		{"the listing", []string{"blast-radius", "--org", "acme", "--policy", blast, "--vex", vex}},
		{"the callers", []string{"permissions", "--org", "acme", "--policy", permissions, "--tree", root}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())

			var stdout, stderr bytes.Buffer

			source := &interruptingSource{interrupt: cancel}

			e := newEnv(&stdout, &stderr)
			e.pulls(source)
			e.reads(source)

			code := run(ctx, e, append([]string{"assert"}, tt.args...))
			if code != exitBlind || stdout.Len() != 0 || stderr.String() != "stele: interrupted before the run could finish\n" {
				t.Fatalf("run = %d, stdout %q, stderr %q, want %d, no report and the one line",
					code, stdout.String(), stderr.String(), exitBlind)
			}
		})
	}
}

// TestCommandsDoNotShareState: two runs at once, each handed its own
// forge, each see only their own.
func TestCommandsDoNotShareState(t *testing.T) {
	t.Parallel()

	root := publicGood(t)
	args := append(refArgs(latestRef), "--trusted-root", root)

	t.Run("a forge that holds the approval", func(t *testing.T) {
		t.Parallel()

		e := servedBy(t, gh.Snapshot{Dir: "testdata/base-images"})

		for range 20 {
			if code, _, stderr := runBase(t, e, basePolicy(), args...); code != exitOK {
				t.Fatalf("exit = %d, want %d: %s", code, exitOK, stderr)
			}
		}
	})

	t.Run("a forge that cannot be read", func(t *testing.T) {
		t.Parallel()

		e := servedBy(t, &storeForge{err: gh.ErrForbidden})

		for range 20 {
			if code, stdout, _ := runBase(t, e, basePolicy(), args...); code != exitBlind {
				t.Fatalf("exit = %d, want %d: %s", code, exitBlind, stdout)
			}
		}
	})
}
