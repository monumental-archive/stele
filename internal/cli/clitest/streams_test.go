package clitest_test

import (
	"fmt"
	"io"
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/tbtest"
)

// TestSweepFailsEachWriteInTurn: every write of a run is failed once,
// alone, and one whose failure the run does not answer with ExitIO is
// named.
func TestSweepFailsEachWriteInTurn(t *testing.T) {
	t.Parallel()

	// answers writes twice to stdout and once to stderr, and answers the
	// failure of write n, counted over both, with codes[n].
	answers := func(runs *int, codes ...int) func(stdout, stderr io.Writer) int {
		return func(stdout, stderr io.Writer) int {
			*runs++

			ended := command.ExitOK

			for n, w := range []io.Writer{stdout, stdout, stderr} {
				if _, err := fmt.Fprintf(w, "write %d", n); err != nil {
					ended += codes[n]
				}
			}

			return ended
		}
	}

	for _, tt := range []struct {
		name  string
		codes []int
		said  []string
	}{
		{name: "each answered", codes: []int{command.ExitIO, command.ExitIO, command.ExitIO}},
		{
			name: "stdout's second swallowed", codes: []int{command.ExitIO, command.ExitOK, command.ExitIO},
			said: []string{"stdout write 2 failed but the run ended 0, want 3"},
		},
		{
			name:  "stdout's first and stderr's called something else",
			codes: []int{command.ExitRefused, command.ExitIO, command.ExitBlind},
			said: []string{
				"stdout write 1 failed but the run ended 1, want 3", "stderr write 1 failed but the run ended 4, want 3",
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			runs := 0

			got := tbtest.Refused(t, "", func(tb testing.TB) { tb.Helper(); clitest.Sweep(tb, answers(&runs, tt.codes...)) })
			if !slices.Equal(got.Said, tt.said) || runs != 4 {
				t.Errorf("Sweep said %q over %d runs, want %q over the first and one a write", got.Said, runs, tt.said)
			}
		})
	}
}

// TestASweepOverNothingProvesNothing: a run that writes nothing has no
// write to fail.
func TestASweepOverNothingProvesNothing(t *testing.T) {
	t.Parallel()

	got := tbtest.Refused(t, "", func(tb testing.TB) {
		tb.Helper()
		clitest.Sweep(tb, func(io.Writer, io.Writer) int { return command.ExitIO })
	})

	want := []string{"the run wrote nothing — a sweep over no writes proves nothing"}
	if !slices.Equal(got.Said, want) || got.Blamed != "" {
		t.Errorf("Sweep refused %+v, want %q at its caller", got, want)
	}
}

// TestSweepIn sweeps a command line: each line echo writes, and the one
// it fails with.
func TestSweepIn(t *testing.T) {
	t.Parallel()

	e := clitest.NewEnv(t)
	clitest.SweepIn(t, e, echo, []string{"echo", "a", "b"})
	clitest.SweepIn(t, e, echo, []string{"echo"})

	silent := func(*command.Env) *command.Node { return &command.Node{Name: "echo", Run: command.Bind(0, ignores)} }

	got := tbtest.Refused(t, t.TempDir(), func(tb testing.TB) {
		tb.Helper()
		clitest.SweepIn(tb, e, silent, []string{"echo"})
	})
	if len(got.Said) != 1 {
		t.Errorf("a command that writes nothing was swept: %q", got.Said)
	}
}

func TestFailWriter(t *testing.T) {
	t.Parallel()

	if n, err := (clitest.FailWriter{}).Write([]byte("x")); n != 0 || err == nil || err.Error() != "sink closed" {
		t.Errorf("Write = %d, %v", n, err)
	}
}
