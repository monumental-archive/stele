// How a command fails: it returns an error, and one place writes it and
// chooses the exit code (stele#592). A failure's class says which of
// the five codes it is; the words are the error's own.

package command

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
)

// The five exit codes, all printed by `stele help` and enumerated in
// MAINTENANCE.md, which surface_internal_test.go holds to the binary.
const (
	ExitOK = 0
	// ExitRefused is a judgment that found divergence, or a derivation
	// that will not stand: distinct from a wrong invocation and from a
	// stream that failed.
	ExitRefused = 1
	ExitUsage   = 2
	ExitIO      = 3
	// ExitBlind is CANNOT_JUDGE's own code: the run could not see enough
	// to judge.
	ExitBlind = 4
)

// classedError is what the four classes share: the error they classify,
// whose text is theirs and which stays reachable through them.
type classedError struct{ err error }

func (c classedError) Error() string { return c.err.Error() }

func (c classedError) Unwrap() error { return c.err }

type (
	// usageError is a wrong invocation: exit 2.
	usageError struct{ classedError }
	// refusedError is a judgment that found divergence, or a derivation
	// that will not stand: exit 1.
	refusedError struct{ classedError }
	// blindError is a run that could not see enough to judge: exit 4.
	blindError struct{ classedError }
	// outputError is an output that could not be written: exit 3.
	outputError struct{ classedError }
)

// AsUsage classes err as a wrong invocation.
func AsUsage(err error) error { return usageError{classedError{err}} }

// UsageOf is a usage error found by a command itself, which says which
// command was invoked wrong.
func UsageOf(command string, err error) error {
	return AsUsage(fmt.Errorf("%s: %w", command, err))
}

// AsRefused classes err as a judgment that found divergence.
func AsRefused(err error) error { return refusedError{classedError{err}} }

// AsBlind classes err as a run that could not see enough to judge.
func AsBlind(err error) error { return blindError{classedError{err}} }

// AsOutput classes err as an output that could not be written.
func AsOutput(err error) error { return outputError{classedError{err}} }

// ErrReported is the failure a sealed report already states. The report
// is the check's own finding, so nothing is written beside it.
var ErrReported = errors.New("the report states the verdict")

// Worst is the failure of a run that judged several subjects apart, nil
// when none failed: an output that was not written, else a judgment that
// found divergence, else one that could not see. Divergence comes before
// blindness here because each subject has a report of its own, so what
// one could not see takes nothing from what another found.
func Worst(failures ...error) error {
	order := []int{ExitOK, ExitBlind, ExitRefused, ExitUsage, ExitIO}
	worst, at := error(nil), 0

	for _, err := range failures {
		if err == nil {
			continue
		}

		if rank := slices.Index(order, exitCode(err)); rank > at {
			worst, at = err, rank
		}
	}

	return worst
}

// Interrupted is the failure of a run whose context has ended, nil
// while it has not. Such a run is blind: whatever it had read, it was
// stopped before it could judge.
func Interrupted(ctx context.Context) error {
	if ctx.Err() == nil {
		return nil
	}

	return AsBlind(errors.New("stele: interrupted before the run could finish"))
}

// conclude writes a command's failure to stderr and returns the exit
// code of its class. Whatever an interrupted run failed with, the
// interrupt is why. A failure that cannot be written is an output
// failure whatever else it was. A command asked for its flags has
// answered (flag.ErrHelp).
func conclude(ctx context.Context, stderr io.Writer, err error) int {
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return ExitOK
	case errors.Is(err, ErrReported):
		return exitCode(err)
	}

	if cut := Interrupted(ctx); cut != nil {
		err = cut
	}

	if _, werr := fmt.Fprintln(stderr, err); werr != nil {
		return ExitIO
	}

	return exitCode(err)
}

// exitCode is the code of a failure's class. An error of no class is a
// refusal.
func exitCode(err error) int {
	var (
		usage  usageError
		blind  blindError
		output outputError
	)

	switch {
	case errors.As(err, &usage):
		return ExitUsage
	case errors.As(err, &blind):
		return ExitBlind
	case errors.As(err, &output):
		return ExitIO
	default:
		return ExitRefused
	}
}
