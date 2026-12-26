package cli

import (
	"io"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/command"
)

// runTree runs one command line of the whole surface, each command over
// e, for a test whose rows are several commands'.
func runTree(t *testing.T, e *command.Env, args []string, stdout, stderr io.Writer) int {
	t.Helper()

	in := *e
	in.Stdout, in.Stderr = stdout, stderr

	return command.Run(t.Context(), &in, tree(&in), args)
}
