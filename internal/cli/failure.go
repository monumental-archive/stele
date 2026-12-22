// How a command fails: it returns an error, and one place writes it and
// chooses the exit code (stele#592). A failure's class says which of
// the five codes it is; the words are the error's own.

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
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

func asUsage(err error) error { return usageError{classedError{err}} }

// usageOf is a usage error found by a command itself, which says which
// command was invoked wrong.
func usageOf(command string, err error) error {
	return asUsage(fmt.Errorf("%s: %w", command, err))
}

func asRefused(err error) error { return refusedError{classedError{err}} }

func asBlind(err error) error { return blindError{classedError{err}} }

func asOutput(err error) error { return outputError{classedError{err}} }

// errReported is the failure a sealed report already states. The report
// is the check's own finding, so nothing is written beside it.
var errReported = errors.New("the report states the verdict")

// interrupted is the failure of a run whose context has ended, nil
// while it has not. Such a run is blind: whatever it had read, it was
// stopped before it could judge.
func interrupted(ctx context.Context) error {
	if ctx.Err() == nil {
		return nil
	}

	return asBlind(errors.New("stele: interrupted before the run could finish"))
}

// conclude writes a command's failure to stderr and returns the exit
// code of its class. An error of no class is a refusal. Whatever an
// interrupted run failed with, the interrupt is why. A failure that
// cannot be written is an output failure whatever else it was. A
// command asked for its flags has answered (flag.ErrHelp).
func conclude(ctx context.Context, stderr io.Writer, err error) int {
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return exitOK
	}

	if !errors.Is(err, errReported) {
		if cut := interrupted(ctx); cut != nil {
			err = cut
		}

		if _, werr := fmt.Fprintln(stderr, err); werr != nil {
			return exitIO
		}
	}

	var (
		usage  usageError
		blind  blindError
		output outputError
	)

	switch {
	case errors.As(err, &usage):
		return exitUsage
	case errors.As(err, &blind):
		return exitBlind
	case errors.As(err, &output):
		return exitIO
	default:
		return exitRefused
	}
}
