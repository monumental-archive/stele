// How a command's failure becomes its exit code and its one line
// (stele#592).

package cli

import (
	"bytes"
	"context"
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
	"github.com/monumental-archive/stele/internal/standin"
	"github.com/monumental-archive/stele/internal/trust"
)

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
	w.env.signs(interruptingSigner{Signer: registeringSigner{bv: w.BV}, interrupt: interrupt, signed: &signed})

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
