package command_test

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

func TestExitCodeOfEachErrorClass(t *testing.T) {
	t.Parallel()

	const cut = "stele: interrupted before the run could finish\n"

	said := errors.New("the words")

	for _, tt := range []struct {
		name        string
		interrupted bool
		fail        error
		want        int
		stderr      string
	}{
		{name: "nil", want: command.ExitOK},
		{name: "usage", fail: command.AsUsage(said), want: command.ExitUsage, stderr: "the words\n"},
		{
			name: "usage, naming its command", fail: command.UsageOf("stele weigh", said), want: command.ExitUsage,
			stderr: "stele weigh: the words\n",
		},
		{name: "refused", fail: command.AsRefused(said), want: command.ExitRefused, stderr: "the words\n"},
		{name: "blind", fail: command.AsBlind(said), want: command.ExitBlind, stderr: "the words\n"},
		{name: "output", fail: command.AsOutput(said), want: command.ExitIO, stderr: "the words\n"},
		{name: "no class", fail: said, want: command.ExitRefused, stderr: "the words\n"},
		{
			name: "a class under more words", fail: fmt.Errorf("in all: %w", command.AsBlind(said)),
			want: command.ExitBlind, stderr: "in all: the words\n",
		},
		{name: "the flags were asked for", fail: flag.ErrHelp, want: command.ExitOK},
		{name: "a report that says so itself", fail: command.AsRefused(command.ErrReported), want: command.ExitRefused},
		{
			name: "a cancelled context, whatever the error's class", interrupted: true,
			fail: command.AsRefused(said), want: command.ExitBlind, stderr: cut,
		},
		{name: "a cancelled context the run did not notice", interrupted: true, want: command.ExitOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			if tt.interrupted {
				cancel()
			}

			var stdout, stderr bytes.Buffer

			code := command.Run(ctx, command.NewEnv(&stdout, &stderr, none), failing(tt.fail), nil)
			if code != tt.want || stderr.String() != tt.stderr || stdout.Len() != 0 {
				t.Errorf("exit = %d, stdout %q, stderr %q, want %d, nothing and %q",
					code, stdout.String(), stderr.String(), tt.want, tt.stderr)
			}
		})
	}
}

// failing is a command that fails with err.
func failing(err error) *command.Node {
	return &command.Node{Run: func(context.Context, []string) error { return err }}
}

// TestExitCodesAreTheOnesPromised: the numbers MAINTENANCE.md promises a
// caller.
func TestExitCodesAreTheOnesPromised(t *testing.T) {
	t.Parallel()

	got := []int{command.ExitOK, command.ExitRefused, command.ExitUsage, command.ExitIO, command.ExitBlind}
	if want := []int{0, 1, 2, 3, 4}; !slices.Equal(got, want) {
		t.Errorf("the exit codes are %v, want %v", got, want)
	}
}

// TestAClassedErrorIsStillItself: a class adds no words, and what it
// classes stays reachable.
func TestAClassedErrorIsStillItself(t *testing.T) {
	t.Parallel()

	said := errors.New("the words")

	if got := command.ErrReported.Error(); got != "the report states the verdict" {
		t.Errorf("ErrReported = %q", got)
	}

	for name, err := range map[string]error{
		"usage": command.AsUsage(said), "refused": command.AsRefused(said),
		"blind": command.AsBlind(said), "output": command.AsOutput(said),
	} {
		if err.Error() != "the words" || !errors.Is(err, said) {
			t.Errorf("%s = %v, want the error it classes", name, err)
		}
	}
}

// TestWorst: the order several judgments of one run are ended in,
// whichever came first.
func TestWorst(t *testing.T) {
	t.Parallel()

	said := errors.New("the words")
	ranked := []error{nil, command.AsBlind(said), command.AsRefused(said), command.AsUsage(said), command.AsOutput(said)}

	for i, low := range ranked {
		for _, high := range ranked[i:] {
			for _, failures := range [][]error{{low, high}, {high, low}} {
				//nolint:errorlint // which of the two values came back, not what it wraps
				if got := command.Worst(failures...); got != high {
					t.Errorf("Worst(%T, %T) = %T, want %T", failures[0], failures[1], got, high)
				}
			}
		}
	}

	first := command.AsBlind(errors.New("the first"))
	//nolint:errorlint // which of the two values came back, not what it wraps
	if got := command.Worst(first, command.AsBlind(said)); got != first {
		t.Errorf("of two alike Worst = %v, want the first", got)
	}

	if got := command.Worst(); got != nil {
		t.Errorf("Worst of nothing = %v", got)
	}
}

// TestAFailureThatCannotBeWritten: whatever failed, not being able to
// say so is the answer.
func TestAFailureThatCannotBeWritten(t *testing.T) {
	t.Parallel()

	var stdout bytes.Buffer

	e := command.NewEnv(&stdout, clitest.FailWriter{}, none)
	if got := command.Run(t.Context(), e, failing(command.AsUsage(errors.New("the words"))), nil); got != command.ExitIO {
		t.Errorf("exit = %d, want %d", got, command.ExitIO)
	}
}

// TestInterrupted: a run is blind once its context has ended, and
// nothing before.
func TestInterrupted(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())

	if err := command.Interrupted(ctx); err != nil {
		t.Errorf("Interrupted = %v before the context ended", err)
	}

	cancel()

	got := clitest.Ended(t.Context(), command.Interrupted(ctx))
	if want := "stele: interrupted before the run could finish\n"; got.Code != command.ExitBlind || got.Stderr != want {
		t.Errorf("exit = %d, stderr %q, want %d and %q", got.Code, got.Stderr, command.ExitBlind, want)
	}
}
