package clitest

import (
	"errors"
	"io"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/command"
)

// FailWriter fails every write.
type FailWriter struct{}

func (FailWriter) Write([]byte) (int, error) { return 0, errors.New("sink closed") }

// sink counts what is written to it, and fails the write numbered
// failAt, counting from one.
type sink struct{ writes, failAt int }

func (s *sink) Write(p []byte) (int, error) {
	s.writes++
	if s.writes == s.failAt {
		return 0, io.ErrClosedPipe
	}

	return len(p), nil
}

// Sweep runs a command once per write it makes, failing exactly that
// write: every stdout write, then every stderr write. Every run must
// exit command.ExitIO.
func Sweep(tb testing.TB, run func(stdout, stderr io.Writer) int) {
	tb.Helper()

	var stdout, stderr sink
	run(&stdout, &stderr)

	//mutants:equivalent conditional_binary 5 == <= writes are counted up from none
	if stdout.writes+stderr.writes == 0 {
		tb.Fatalf("the run wrote nothing — a sweep over no writes proves nothing")
	}

	for n := range stdout.writes {
		if code := run(&sink{failAt: n + 1}, io.Discard); code != command.ExitIO {
			tb.Errorf("stdout write %d failed but the run ended %d, want %d", n+1, code, command.ExitIO)
		}
	}

	for n := range stderr.writes {
		if code := run(io.Discard, &sink{failAt: n + 1}); code != command.ExitIO {
			tb.Errorf("stderr write %d failed but the run ended %d, want %d", n+1, code, command.ExitIO)
		}
	}
}

// SweepIn is Sweep over one command line, as RunIn runs it.
func SweepIn(tb testing.TB, e *command.Env, cmd Command, args []string) {
	tb.Helper()

	Sweep(tb, func(stdout, stderr io.Writer) int { return RunIn(tb.Context(), e, cmd, args, stdout, stderr) })
}
