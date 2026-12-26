// How a command's failure becomes its exit code and its one line
// (stele#592).

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/oci"
	"github.com/monumental-archive/stele/internal/osv"
	"github.com/monumental-archive/stele/internal/standin"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// TestAVerifyThatCannotWriteItsOutputSaysWhy: the exit code says the
// output failed, and the one line says how.
func TestAVerifyThatCannotWriteItsOutputSaysWhy(t *testing.T) {
	t.Parallel()

	px := files(t)
	e := newVerifyEnv(clitest.NewEnv(t))
	e.NewBundleVerifier = func([]byte) (verify.BundleVerifier, error) {
		return clitest.ScriptedBV{Payload: []byte(vsaStatement)}, nil
	}
	e.NewStore = func(bool) verify.Store { return clitest.ScriptedStore{} }

	var stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"verify", "vsa", "--policy", px.policy, "--trusted-root", px.root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	}, clitest.FailWriter{}, &stderr)
	if code != command.ExitIO || stderr.String() != "sink closed\n" {
		t.Fatalf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), command.ExitIO, "sink closed\n")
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

	e := newVerifyEnv(clitest.NewEnv(t))
	e.NewBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return clitest.ScriptedBV{}, nil }
	e.NewStore = func(bool) verify.Store { return interruptingStore{interrupt: cancel} }

	code := e.run(ctx, []string{
		"verify", "vsa", "--json", "--policy", px.policy, "--trusted-root", px.root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	}, &stdout, &stderr)
	if code != command.ExitBlind || stdout.Len() != 0 {
		t.Fatalf("run = %d, stdout %q, want %d and no report", code, stdout.String(), command.ExitBlind)
	}

	if !strings.HasSuffix(stderr.String(), "stele: interrupted before the run could finish\n") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

// TestADeriveThatCannotWriteItsOutputSaysWhy: over each way a derive
// mode writes, lines and documents alike.
func TestADeriveThatCannotWriteItsOutputSaysWhy(t *testing.T) {
	t.Parallel()

	history := newDeriveTestEnv(t)
	withHistory(history, releaseHistory(), nil)

	missing := filepath.Join(t.TempDir(), "absent", "population.json")

	for _, tt := range []struct {
		name   string
		e      *deriveEnv
		args   []string
		stdout io.Writer
		stderr string
	}{
		{
			name: "lines", e: history, args: []string{"derive", "version", "--git-dir", "."},
			stdout: clitest.FailWriter{}, stderr: "sink closed\n",
		},
		{
			name: "a document", e: newDeriveTestEnv(t), stdout: clitest.FailWriter{},
			args: []string{"derive", "classes", "--policy", classesPolicy(t), "--classes", "firmware"},
			stderr: "derive: classes: the evidence declares firmware\n" +
				"sink closed\n",
		},
		{
			name: "the population", e: popEnv(t, popOrg()), stdout: clitest.FailWriter{},
			args:   []string{"derive", "population", "--policy", popPolicy(t, popRoster), "--org", "acme"},
			stderr: "jsonx: encode: sink closed\n",
		},
		{
			name: "the population's file", e: popEnv(t, popOrg()), stdout: io.Discard,
			args: []string{
				"derive", "population", "--policy", popPolicy(t, popRoster), "--org", "acme", "--out", missing,
			},
			stderr: "derive population: derive: --out: open " + missing + ": no such file or directory\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stderr bytes.Buffer

			if code := tt.e.run(
				t.Context(), tt.args, tt.stdout, &stderr,
			); code != command.ExitIO || stderr.String() != tt.stderr {
				t.Fatalf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), command.ExitIO, tt.stderr)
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

// interruptingScanner is a scanner the run is interrupted while waiting
// for.
type interruptingScanner struct{ interrupt context.CancelFunc }

func (s interruptingScanner) Scan(ctx context.Context, _ []byte) (*osv.Report, error) {
	s.interrupt()

	return nil, fmt.Errorf("scanning: %w", ctx.Err())
}

// TestAnInterruptedDeriveWritesNoDocument: what it could not finish
// reading is not a refusal, and a plan whose refusals are the interrupt
// is not written.
func TestAnInterruptedDeriveWritesNoDocument(t *testing.T) {
	t.Parallel()

	snap := vexSubjectsSnapshot(t)

	for _, tt := range []struct {
		name string
		args []string
		arm  func(e *deriveEnv, interrupt context.CancelFunc)
	}{
		{
			name: "a history", args: []string{"derive", "release-plan", "--git-dir", "."},
			arm: func(e *deriveEnv, interrupt context.CancelFunc) {
				withHistory(e, &interruptingHistory{interrupt: interrupt}, nil)
			},
		},
		{
			name: "a listing",
			args: []string{"derive", "population", "--policy", popPolicy(t, popRoster), "--org", "acme"},
			arm: func(e *deriveEnv, interrupt context.CancelFunc) {
				e.NewForge = func() gh.Forge { return &clitest.InterruptingForge{Interrupt: interrupt} }
			},
		},
		{
			name: "a plan of several decisions",
			args: []string{
				"derive", "vex-subjects", "--org", "acme", "--policy", snap.policy,
				"--decision", snap.decision, "--snapshot", snap.dir,
			},
			arm: func(e *deriveEnv, interrupt context.CancelFunc) {
				withScanner(e.Env, interruptingScanner{interrupt: interrupt})
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			var stdout, stderr bytes.Buffer

			e := newDeriveTestEnv(t)
			tt.arm(e, cancel)

			if code := e.run(ctx, tt.args, &stdout, &stderr); code != command.ExitBlind || stdout.Len() != 0 {
				t.Fatalf("run = %d, stdout %q, want %d and no document", code, stdout.String(), command.ExitBlind)
			}

			if !strings.HasSuffix(stderr.String(), "stele: interrupted before the run could finish\n") {
				t.Fatalf("stderr = %q", stderr.String())
			}
		})
	}
}

// TestAnEmitThatCannotWriteItsOutputSaysWhy: over each way an emit mode
// writes, lines and documents alike.
func TestAnEmitThatCannotWriteItsOutputSaysWhy(t *testing.T) {
	px := emitFiles(t)

	chained := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
	chained.emitsChain(t, &fakeEmitGit{notes: map[string][]byte{}}, nil)

	enriched := newEnrWorld(t)

	for _, tt := range []struct {
		name   string
		e      *emitEnv
		args   []string
		stderr string
	}{
		{"a chain", chained, chainArgs(px), "sink closed\n"},
		{"a decision", decisionEnv(t), newDecisionRun(t).args(), "sink closed\n"},
		{
			"a manifest", newEmitTestEnv(t),
			append([]string{verbEmit}, theRelease(t).args("go-binary", "--leg-lines", goBinaryLines(t))...),
			"jsonx: encode: sink closed\n",
		},
		{
			"an enrichment", enriched.env, enriched.args(),
			"emit: enrichment: mise/mise.lock from the policy tree\n" +
				"emit: enrichment: Cargo.lock from the source tree\n" +
				"emit: enrichment: package-lock.json: the source tree carries no package-lock.json — not claimed\n" +
				"emit: enrichment: 5 resolved dependencies\njsonx: encode: sink closed\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stderr bytes.Buffer

			code := tt.e.run(t.Context(), tt.args, clitest.FailWriter{}, &stderr)
			if code != command.ExitIO || stderr.String() != tt.stderr {
				t.Fatalf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), command.ExitIO, tt.stderr)
			}
		})
	}
}

// interruptingSigner signs, and the run is interrupted once it has.
type interruptingSigner struct {
	emit.Signer

	interrupt context.CancelFunc
	signed    *int
}

func (s interruptingSigner) Sign(ctx context.Context, payload []byte) ([]byte, error) {
	bundle, err := s.Signer.Sign(ctx, payload)
	if err == nil {
		*s.signed++
	}

	s.interrupt()

	return bundle, err
}

// interruptingBV accepts every bundle, and the run is interrupted once
// it has judged one.
type interruptingBV struct {
	digestBV

	interrupt context.CancelFunc
}

func (b interruptingBV) Blob(bundle []byte, id trust.Identity, sha string) (*trust.Verified, error) {
	b.interrupt()

	return b.digestBV.Blob(bundle, id, sha)
}

// interruptedReadout is a staged ledger the run is interrupted while
// reading back.
type interruptedReadout struct {
	stagingGit

	interrupt context.CancelFunc
}

func (g *interruptedReadout) Note(ctx context.Context, rev string) ([]byte, error) {
	note, err := g.stagingGit.Note(ctx, rev)
	if len(note) > 0 {
		g.interrupt()
	}

	return note, err
}

// interruptedEmit is one emission the run is interrupted in.
type interruptedEmit struct {
	e    *emitEnv
	args []string
	// held says what the run must have left alone.
	held func(t *testing.T)
}

// unwritten holds the paths given to not being there.
func unwritten(paths ...string) func(t *testing.T) {
	return func(t *testing.T) {
		t.Helper()

		for _, path := range paths {
			if written(path) {
				t.Errorf("an interrupted run wrote %s", path)
			}
		}
	}
}

// stopsAtTheClock interrupts the run when it asks the time, which is
// when what it is about to write has been judged.
func (e *emitEnv) stopsAtTheClock(interrupt context.CancelFunc) {
	now := e.Clock
	e.Clock = func() time.Time {
		interrupt()

		return now()
	}
}

// TestAnInterruptedEmitPublishesNothing: whatever an emission had read or
// signed when it was interrupted, it signs nothing more, appends and
// pushes nothing, and writes no document.
func TestAnInterruptedEmitPublishesNothing(t *testing.T) {
	for _, tt := range []struct {
		name    string
		arrange func(t *testing.T, interrupt context.CancelFunc) interruptedEmit
	}{
		{"a chain, once its first statement is signed", interruptedChain},
		{"a chain's links, read back to be written out", interruptedLinks},
		{"a chain's append, its first link judged", interruptedAppend},
		{"a source verdict, once it is signed", interruptedSourceVerdict},
		{"a release verdict, once it is reached", interruptedReleaseVerdict},
		{"an enrichment, before its source is read", interruptedEnrichment},
		{"a decision, once it is made", interruptedDecision},
		{"a manifest", interruptedManifest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			emission := tt.arrange(t, cancel)

			var stdout, stderr bytes.Buffer

			code := emission.e.run(ctx, emission.args, &stdout, &stderr)
			if code != command.ExitBlind || stderr.String() != "stele: interrupted before the run could finish\n" {
				t.Fatalf("run = %d, stderr %q, want %d and the one line", code, stderr.String(), command.ExitBlind)
			}

			if strings.Contains(stdout.String(), "{") {
				t.Errorf("an interrupted run printed a document: %q", stdout.String())
			}

			emission.held(t)
		})
	}
}

// signingCosign is the shipped signer over a stand-in that answers
// sign-blob alone.
type signingCosign struct{ cosignSigner }

func (signingCosign) Check(context.Context) error { return nil }

// interruptedChain signs through the shipped signer, which is what
// refuses to sign for a run that has ended.
func interruptedChain(t *testing.T, interrupt context.CancelFunc) interruptedEmit {
	t.Helper()

	w := newSplitWorld(t)
	remote := w.linked(t, 2)
	pushed := w.commit(t, "the push")
	w.publish(t, remote)

	local := clone(t, remote)
	founded := ledger(t, remote)
	signed := 0

	dir := standin.Plant(t, "cosign", &standin.Spec{WriteAfter: "--bundle", Write: `{"stub":"bundle"}`})
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	withVerifier(w.env.Env, clitest.ScriptedBV{})
	w.env.signs(interruptingSigner{
		Signer: signingCosign{cosignSigner{dir: t.TempDir()}}, interrupt: interrupt, signed: &signed,
	})

	return interruptedEmit{
		e:    w.env,
		args: w.chainArgs(dirFlags(local), pushed),
		held: func(t *testing.T) {
			t.Helper()

			if signed != 1 {
				t.Errorf("signed %d statement(s), want the one the interrupt followed", signed)
			}

			if ledger(t, local) != founded || ledger(t, remote) != founded {
				t.Error("an interrupted run moved a ledger")
			}
		},
	}
}

func interruptedLinks(t *testing.T, interrupt context.CancelFunc) interruptedEmit {
	t.Helper()

	g := &interruptedReadout{
		fakeEmitGit: &fakeEmitGit{notes: map[string][]byte{}}, interrupt: interrupt,
	}
	e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
	e.emitsChain(t, g, nil)

	px := emitFiles(t)
	out := filepath.Join(t.TempDir(), "links")

	return interruptedEmit{
		e: e, args: append(chainArgs(px), "--no-append", "--out", out),
		held: func(t *testing.T) {
			t.Helper()
			unwritten(out)(t)

			if g.staged {
				t.Error("the staging was left in place")
			}
		},
	}
}

func interruptedAppend(t *testing.T, interrupt context.CancelFunc) interruptedEmit {
	t.Helper()

	w := newSplitWorld(t)
	remote := w.linked(t, 2)
	pushed := w.commit(t, "the push")
	w.publish(t, remote)

	local := clone(t, remote)
	founded := ledger(t, remote)
	links := w.sign(t, dirFlags(local), pushed)

	withVerifier(w.env.Env, interruptingBV{interrupt: interrupt})

	return interruptedEmit{
		e: w.env, args: w.appendArgs(dirFlags(local), links),
		held: func(t *testing.T) {
			t.Helper()

			if ledger(t, local) != founded || ledger(t, remote) != founded {
				t.Error("an interrupted run appended to a ledger")
			}
		},
	}
}

func interruptedSourceVerdict(t *testing.T, interrupt context.CancelFunc) interruptedEmit {
	t.Helper()

	w := newSourceWorld(t)
	w.build(t)

	signed := 0
	w.env.signs(interruptingSigner{Signer: registeringSigner{bv: w.bv}, interrupt: interrupt, signed: &signed})

	args, run := w.sourceArgs(t, sourcePolicy(t, true))

	return interruptedEmit{e: w.env, args: args, held: unwritten(run.source)}
}

func interruptedReleaseVerdict(t *testing.T, interrupt context.CancelFunc) interruptedEmit {
	t.Helper()

	w := newSourceWorld(t)
	w.build(t)
	w.env.stopsAtTheClock(interrupt)

	args, run := w.vsaArgs(t, clitest.WritePolicy(t, clitest.Policy), "")

	return interruptedEmit{e: w.env, args: args, held: unwritten(run.predicate)}
}

func interruptedEnrichment(t *testing.T, interrupt context.CancelFunc) interruptedEmit {
	t.Helper()

	w := newEnrWorld(t)
	w.env.NewForge = func() gh.Forge {
		interrupt()

		return clitest.SnapshotAt(t, w.snap)
	}

	out := filepath.Join(t.TempDir(), "enrichment.json")

	return interruptedEmit{e: w.env, args: w.args("--out", out), held: unwritten(out)}
}

func interruptedDecision(t *testing.T, interrupt context.CancelFunc) interruptedEmit {
	t.Helper()

	r := newDecisionRun(t)
	e := decisionEnv(t)
	e.stopsAtTheClock(interrupt)

	return interruptedEmit{e: e, args: r.args(), held: unwritten(r.predicate, r.subjects)}
}

// interruptedManifest reads files alone, so the run is interrupted before
// it starts.
func interruptedManifest(t *testing.T, interrupt context.CancelFunc) interruptedEmit {
	t.Helper()
	interrupt()

	out := filepath.Join(t.TempDir(), "manifest.json")
	args := theRelease(t).args("go-binary", "--leg-lines", goBinaryLines(t), "--out", out)

	return interruptedEmit{e: newEmitTestEnv(t), args: append([]string{verbEmit}, args...), held: unwritten(out)}
}

// flagCommands is every command that parses flags: the verb and the name
// under it, or the verb alone where it takes flags itself.
func flagCommands(t *testing.T) [][]string {
	t.Helper()

	var out [][]string

	for _, verb := range tree(clitest.NewEnv(t)).Subs {
		for _, sub := range verb.Subs {
			out = append(out, []string{verb.Name, sub.Name})
		}

		if verb.Flags != nil {
			out = append(out, []string{verb.Name})
		}
	}

	return out
}

// TestAskingForTheFlags: -h is a question, answered on stdout.
func TestAskingForTheFlags(t *testing.T) {
	t.Parallel()

	for _, words := range flagCommands(t) {
		name := strings.Join(words, " ")
		args := append(slices.Clone(words), "-h")

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			code := runTree(t, clitest.NewEnv(t), args, &stdout, &stderr)
			if code != command.ExitOK || stderr.Len() != 0 {
				t.Fatalf("exit = %d, stderr %q, want %d and nothing", code, stderr.String(), command.ExitOK)
			}

			if !strings.HasPrefix(stdout.String(), "Usage of stele "+name+":\n  -") {
				t.Fatalf("stdout = %q, want the command's flags", stdout.String())
			}

			if code := runTree(t, clitest.NewEnv(t), args, clitest.FailWriter{}, io.Discard); code != command.ExitIO {
				t.Fatalf("exit = %d with nowhere to print, want %d", code, command.ExitIO)
			}
		})
	}
}

// TestAWrongFlagIsOneLine: the refusal, once, naming the command.
func TestAWrongFlagIsOneLine(t *testing.T) {
	t.Parallel()

	for _, words := range flagCommands(t) {
		name := strings.Join(words, " ")
		args := append(slices.Clone(words), "--conjure")

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			code := runTree(t, clitest.NewEnv(t), args, &stdout, &stderr)
			want := "stele " + name + ": flag provided but not defined: -conjure\n"

			if code != command.ExitUsage || stderr.String() != want || stdout.Len() != 0 {
				t.Fatalf("exit = %d, stdout %q, stderr %q, want %d and %q",
					code, stdout.String(), stderr.String(), command.ExitUsage, want)
			}
		})
	}
}

// TestAnAssertThatCannotWriteItsOutputSaysWhy: a run that judged and
// could not say so names the write that failed, whichever way it ends.
func TestAnAssertThatCannotWriteItsOutputSaysWhy(t *testing.T) {
	t.Parallel()

	snap := evidenceSnapshot(t)
	plans := writePlansFixtures(t, `[{"class": "wasm-npm", "doc": "sbom-npm-lab-wasm"}]`)
	checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)
	pub := newPubFixture(t)

	for _, tt := range []struct {
		name string
		args []string
	}{
		{"evidence", []string{"--org", "acme", "--policy", snap.policy, "--snapshot", snap.dir}},
		{"plans", []string{"--policy", plans.policy, "--classes", "wasm-npm", plans.plan}},
		{"permissions", []string{"--policy", checkout.policy, "--tree", checkout.root, "--callers", checkout.root}},
		{"inventory", []string{plans.plan}},
		{"published", []string{"--policy", pub.policy, "--repo", "acme/widget", "--subjects", pub.subjects, "--rehearsal"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stderr bytes.Buffer

			code := newAssertEnv(clitest.NewEnv(t)).run(
				t.Context(), append([]string{"assert", tt.name}, tt.args...), clitest.FailWriter{}, &stderr,
			)
			if code != command.ExitIO || stderr.String() != "sink closed\n" {
				t.Fatalf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), command.ExitIO, "sink closed\n")
			}
		})
	}
}

// TestFailedOutputWriteSaysWhy: a document that could not be placed is
// an output failure naming the flag and the path it was given.
func TestFailedOutputWriteSaysWhy(t *testing.T) {
	plans := writePlansFixtures(t, `[{"class": "wasm-npm", "doc": "sbom-npm-lab-wasm"}]`)
	pub := newPubFixture(t)
	path := filepath.Join(t.TempDir(), "no-such-dir", "document.json")

	for _, tt := range []struct {
		name, flag string
		args       []string
	}{
		{"level's shield", "--shield", []string{"level", "source", "--repo", "acme/widget"}},
		{"the judged plan set", "--out", []string{
			"assert", "plans", "--policy", plans.policy, "--classes", "wasm-npm",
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
			measured, judged := levelWorld(t, &levelForge{}, nil), newAssertEnv(clitest.NewEnv(t))
			liveStores().serve(judged)

			args := append(slices.Clone(tt.args), tt.flag, path)
			if tt.args[1] == targetPlans {
				args = append(args, plans.plan)
			}

			var stdout, stderr bytes.Buffer

			run := judged.run
			if args[0] == verbLevel {
				run = measured.run
			}

			code := run(t.Context(), args, &stdout, &stderr)
			want := tt.flag + ": open " + path + ": no such file or directory\n"

			if code != command.ExitIO || stderr.String() != want {
				t.Fatalf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), command.ExitIO, want)
			}
		})
	}
}

// TestAnUnreadableDecisionNamesTheTargetThatReadIt: the two targets that
// join against the VEX decisions share the loader and not each other's
// name.
func TestAnUnreadableDecisionNamesTheTargetThatReadIt(t *testing.T) {
	t.Parallel()

	policy := blastSnapshot(t).policy

	vex := t.TempDir()
	if err := os.Symlink("gone", filepath.Join(vex, "acme.openvex.json")); err != nil {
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
			code := newAssertEnv(clitest.NewEnv(t)).run(t.Context(), args, &stdout, &stderr)
			want := "stele assert " + tt.target + ": vex decisions (--vex): " +
				"openat acme.openvex.json: no such file or directory\n"

			if code != command.ExitUsage || stderr.String() != want || stdout.Len() != 0 {
				t.Fatalf("exit = %d, stdout %q, stderr %q, want %d and %q",
					code, stdout.String(), stderr.String(), command.ExitUsage, want)
			}
		})
	}
}

// TestARefusedAssertSaysWhyOnce: a run that could not judge says why and
// that it could not, on stderr and in one piece, whether its report is
// read by a person or a program. The report carries the cause too.
func TestARefusedAssertSaysWhyOnce(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
	}{
		{"as text", []string{"assert", "image-facts"}},
		{"as a document", []string{"assert", "image-facts", "--json"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newAssertEnv(clitest.NewEnv(t))
			e.pulls(clitest.ScriptedOCI{IndexErr: errors.New("registry torn")})
			e.handsFacts(`{"rev": "abc"}`)

			var (
				stdout bytes.Buffer
				stderr writes
			)

			code := e.run(t.Context(), tt.args, &stdout, &stderr)
			want := writes{"assert: registry torn\nstele assert: the run could not see enough to judge\n"}

			if code != command.ExitBlind || !slices.Equal(stderr, want) || !strings.Contains(stdout.String(), "registry torn") {
				t.Fatalf("exit = %d, stdout %q, stderr %q, want %d and %q",
					code, stdout.String(), stderr, command.ExitBlind, want)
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
	gh.Forge
	oci.Reader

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
	blast := blastSnapshot(t)
	checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)

	for _, tt := range []struct {
		name string
		args []string
	}{
		{"the engine", []string{"image-facts"}},
		{"the listing", []string{"blast-radius", "--org", "acme", "--policy", blast.policy, "--vex", blast.vex}},
		{"the callers", []string{"permissions", "--org", "acme", "--policy", checkout.policy, "--tree", checkout.root}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())

			var stdout, stderr bytes.Buffer

			source := &interruptingSource{interrupt: cancel}

			e := newAssertEnv(clitest.NewEnv(t))
			e.pulls(source)
			e.handsFacts(`{"rev": "abc"}`)
			withForge(e.Env, source)

			code := e.run(ctx, append([]string{"assert"}, tt.args...), &stdout, &stderr)
			said := stderr.String()

			if code != command.ExitBlind || stdout.Len() != 0 || said != "stele: interrupted before the run could finish\n" {
				t.Fatalf("run = %d, stdout %q, stderr %q, want %d, no report and the one line",
					code, stdout.String(), stderr.String(), command.ExitBlind)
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

		e := servedBy(t, clitest.SnapshotAt(t, "testdata/base-images"))

		for range 20 {
			if got := runBase(t, e, basePolicy(), args...); got.Code != command.ExitOK {
				t.Fatalf("exit = %d, want %d: %s", got.Code, command.ExitOK, got.Stderr)
			}
		}
	})

	t.Run("a forge that cannot be read", func(t *testing.T) {
		t.Parallel()

		e := servedBy(t, forbiddingForge{})

		for range 20 {
			if got := runBase(t, e, basePolicy(), args...); got.Code != command.ExitBlind {
				t.Fatalf("exit = %d, want %d: %s", got.Code, command.ExitBlind, got.Stdout)
			}
		}
	})
}
