package proc_test

import (
	"context"
	"errors"
	"os/exec"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/proc"
)

// TestRun: a process's own ending is its own error, and one ended by
// the context is the context's.
func TestRun(t *testing.T) {
	t.Parallel()

	t.Run("a process that succeeds", func(t *testing.T) {
		t.Parallel()

		if err := proc.Run(t.Context(), exec.CommandContext(t.Context(), "true")); err != nil {
			t.Fatalf("Run = %v", err)
		}
	})

	t.Run("a process that fails", func(t *testing.T) {
		t.Parallel()

		err := proc.Run(t.Context(), exec.CommandContext(t.Context(), "false"))
		if exit, ok := errors.AsType[*exec.ExitError](err); !ok || exit.ExitCode() != 1 {
			t.Fatalf("Run = %v, want the process's own exit status", err)
		}
	})

	t.Run("a process the context ends", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(t.Context())
		cmd := exec.CommandContext(ctx, "sleep", "60")
		start := time.Now()

		time.AfterFunc(100*time.Millisecond, cancel)

		if err := proc.Run(ctx, cmd); !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want the context's error", err)
		}

		if took := time.Since(start); took > 30*time.Second {
			t.Fatalf("the process ran on for %s", took)
		}

		if state := cmd.ProcessState.String(); state != "signal: terminated" {
			t.Fatalf("the process ended by %q, want to have been asked to terminate", state)
		}
	})

	t.Run("a process that will not end when asked", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		cmd := exec.CommandContext(ctx, "sh", "-c", `trap "" TERM; echo ready; while :; do sleep 0.1; done`)
		cmd.Stdout = onWrite(cancel) // interrupted only once it ignores the request

		if err := proc.Run(ctx, cmd); !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want the context's error", err)
		}

		if state := cmd.ProcessState.String(); state != "signal: killed" {
			t.Fatalf("the process ended by %q, want to have been killed", state)
		}
	})
}

// onWrite calls itself when something is written to it.
type onWrite func()

func (f onWrite) Write(p []byte) (int, error) {
	f()

	return len(p), nil
}
