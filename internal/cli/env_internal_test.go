package cli

import (
	"io"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/command"
)

// runTree runs one command line of the whole surface, each command over
// e, for a test whose rows are several commands'.
func runTree(tb testing.TB, e *command.Env, args []string, stdout, stderr io.Writer) int {
	tb.Helper()

	in := *e
	in.Stdout, in.Stderr = stdout, stderr

	return command.Run(tb.Context(), &in, tree(&in), args)
}
