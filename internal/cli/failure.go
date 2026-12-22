// How a command fails: it returns an error, and one place writes it and
// chooses the exit code (stele#592). A failure's class says which of
// the five codes it is; the words are the error's own.

package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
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

// parseFlags parses one command's flags. A refusal is a usage error
// carrying everything the flag set says about it, so it is written
// once, where every failure is.
func parseFlags(fs *flag.FlagSet, args []string) error {
	var said strings.Builder

	fs.SetOutput(&said)

	if err := fs.Parse(args); err != nil {
		return asUsage(errors.New(strings.TrimSuffix(said.String(), "\n")))
	}

	return nil
}

// conclude writes a command's failure to stderr and returns the exit code
// of its class. An error of no class is a refusal. A failure that
// cannot be written is an output failure whatever else it was.
func conclude(stderr io.Writer, err error) int {
	if err == nil {
		return exitOK
	}

	if !errors.Is(err, errReported) {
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
