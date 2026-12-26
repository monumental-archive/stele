package clitest_test

import (
	"context"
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
				written, err := fmt.Fprintf(w, "write %d", n)
				if err != nil {
					ended += codes[n]
				}

				if err != nil && written != 0 {
					t.Errorf("write %d failed and wrote %d byte(s)", n, written)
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
		{
			name:  "stdout's called blind and stderr's refused",
			codes: []int{command.ExitBlind, command.ExitIO, command.ExitRefused},
			said: []string{
				"stdout write 1 failed but the run ended 4, want 3", "stderr write 1 failed but the run ended 1, want 3",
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

	// One write to each stream is not none.
	both := func(e *command.Env) *command.Node {
		return &command.Node{Name: "echo", Run: func(context.Context, []string) error {
			return e.Document("", func(doc io.Writer, log *command.Latch) error {
				log.Logf("weighing")

				return command.WriteJSONDoc("", 1, doc, log)
			})
		}}
	}
	clitest.SweepIn(t, e, both, []string{"echo"})

	silent := func(*command.Env) *command.Node { return &command.Node{Name: "echo", Run: command.Bind(0, ignores)} }

	got := tbtest.Refused(t, t.TempDir(), func(tb testing.TB) {
		tb.Helper()
		clitest.SweepIn(tb, e, silent, []string{"echo"})
	})
	if len(got.Said) != 1 || got.Blamed != "" {
		t.Errorf("a command that writes nothing was swept: %+v", got)
	}
}

func TestFailWriter(t *testing.T) {
	t.Parallel()

	if n, err := (clitest.FailWriter{}).Write([]byte("x")); n != 0 || err == nil || err.Error() != "sink closed" {
		t.Errorf("Write = %d, %v", n, err)
	}
}
