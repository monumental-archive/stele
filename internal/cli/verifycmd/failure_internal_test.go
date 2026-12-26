// How a run that could not finish, or could not say what it found, ends.

package verifycmd

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/verify"
)

// TestAVerifyThatCannotWriteItsOutputSaysWhy: the exit code says the
// output failed, and the one line says how.
func TestAVerifyThatCannotWriteItsOutputSaysWhy(t *testing.T) {
	t.Parallel()

	px := clitest.NewInputs(t)
	e := newVerifyEnv(clitest.NewEnv(t))
	e.NewBundleVerifier = func([]byte) (verify.BundleVerifier, error) {
		return clitest.ScriptedBV{Payload: []byte(vsaStatement)}, nil
	}
	e.NewStore = func(bool) verify.Store { return clitest.ScriptedStore{} }

	var stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"verify", "vsa", "--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.Subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	}, clitest.FailWriter{}, &stderr)
	if code != command.ExitIO || stderr.String() != "sink closed\n" {
		t.Fatalf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), command.ExitIO, "sink closed\n")
	}
}

// interruptingStore is a store the run is interrupted while reading.
type interruptingStore struct{ interrupt context.CancelFunc }

func (s interruptingStore) Bundles(ctx context.Context, _, _ string, _ verify.Absence) ([]verify.StoredBundle, error) {
	s.interrupt()

	return nil, fmt.Errorf("reading the store: %w", ctx.Err())
}

// TestAnInterruptedVerifySealsNoVerdict: the store it could not finish
// reading is not evidence that failed.
func TestAnInterruptedVerifySealsNoVerdict(t *testing.T) {
	t.Parallel()

	px := clitest.NewInputs(t)
	ctx, cancel := context.WithCancel(t.Context())

	var stdout, stderr bytes.Buffer

	e := newVerifyEnv(clitest.NewEnv(t))
	e.NewBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return clitest.ScriptedBV{}, nil }
	e.NewStore = func(bool) verify.Store { return interruptingStore{interrupt: cancel} }

	code := e.run(ctx, []string{
		"verify", "vsa", "--json", "--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.Subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	}, &stdout, &stderr)
	if code != command.ExitBlind || stdout.Len() != 0 {
		t.Fatalf("run = %d, stdout %q, want %d and no report", code, stdout.String(), command.ExitBlind)
	}

	if !strings.HasSuffix(stderr.String(), "stele: interrupted before the run could finish\n") {
		t.Fatalf("stderr = %q", stderr.String())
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
