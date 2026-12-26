// What the tests of several commands hand them (stele#592).

package cli

import (
	"bytes"
	"io"
	"os"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/standin"
	"github.com/monumental-archive/stele/internal/verify"
)

// TestMain lets the binary serve as its own stand-in cosign
// (internal/standin, stele#320).
func TestMain(m *testing.M) { os.Exit(standin.Main(m)) }

// scripted is an environment that reaches nothing, with the
// cryptographic verifier and the store scripted.
func scripted(t *testing.T, bv verify.BundleVerifier, store verify.Store) *command.Env {
	t.Helper()

	e := clitest.NewEnv(t)
	withVerifier(e, bv)
	e.NewStore = func(bool) verify.Store { return store }

	return e
}

// withVars hands a command the process's variables, by name.
func withVars(e *command.Env, vars map[string]string) {
	e.Getenv = func(name string) string { return vars[name] }
}

// withForge hands a command a scripted forge.
func withForge(e *command.Env, f gh.Forge) { e.NewForge = func() gh.Forge { return f } }

// withVerifier hands it a scripted cryptographic verifier.
func withVerifier(e *command.Env, bv verify.BundleVerifier) {
	e.NewBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return bv, nil }
}

// runTree runs one command line of the whole surface, each command over
// e, for a test whose rows are several commands'.
func runTree(t *testing.T, e *command.Env, args []string, stdout, stderr io.Writer) int {
	t.Helper()

	in := *e
	in.Stdout, in.Stderr = stdout, stderr

	return command.Run(t.Context(), &in, tree(&in), args)
}

// ranTree is runTree for a test that reads what the run wrote.
func ranTree(t *testing.T, e *command.Env, args []string) clitest.Ran {
	t.Helper()

	var stdout, stderr bytes.Buffer

	code := runTree(t, e, args, &stdout, &stderr)

	return clitest.Ran{Code: code, Stdout: stdout.String(), Stderr: stderr.String()}
}
