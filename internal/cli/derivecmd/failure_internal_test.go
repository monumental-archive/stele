// How a derive that fails ends: its exit code and its one line
// (stele#592).

package derivecmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/osv"
)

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
				clitest.WithScanner(e.Env, interruptingScanner{interrupt: interrupt})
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
