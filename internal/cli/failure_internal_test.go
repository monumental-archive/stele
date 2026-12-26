// What every command that takes flags answers alike: asked for them, and
// given one it does not have (stele#592).

package cli

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// flagCommands is every command that parses flags: the verb and the name
// under it, or the verb alone where it takes flags itself.
func flagCommands(t *testing.T) [][]string {
	t.Helper()

	var out [][]string

	for _, verb := range tree(clitest.NewEnv(t)).Subs {
		for _, sub := range verb.Subs {
			out = append(out, []string{verb.Name, sub.Name})
		}

		if verb.Flags != nil {
			out = append(out, []string{verb.Name})
		}
	}

	return out
}

// TestAskingForTheFlags: -h is a question, answered on stdout.
func TestAskingForTheFlags(t *testing.T) {
	t.Parallel()

	for _, words := range flagCommands(t) {
		name := strings.Join(words, " ")
		args := append(slices.Clone(words), "-h")

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			code := runTree(t, clitest.NewEnv(t), args, &stdout, &stderr)
			if code != command.ExitOK || stderr.Len() != 0 {
				t.Fatalf("exit = %d, stderr %q, want %d and nothing", code, stderr.String(), command.ExitOK)
			}

			if !strings.HasPrefix(stdout.String(), "Usage of stele "+name+":\n  -") {
				t.Fatalf("stdout = %q, want the command's flags", stdout.String())
			}

			if code := runTree(t, clitest.NewEnv(t), args, clitest.FailWriter{}, io.Discard); code != command.ExitIO {
				t.Fatalf("exit = %d with nowhere to print, want %d", code, command.ExitIO)
			}
		})
	}
}

// TestAWrongFlagIsOneLine: the refusal, once, naming the command.
func TestAWrongFlagIsOneLine(t *testing.T) {
	t.Parallel()

	for _, words := range flagCommands(t) {
		name := strings.Join(words, " ")
		args := append(slices.Clone(words), "--conjure")

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			code := runTree(t, clitest.NewEnv(t), args, &stdout, &stderr)
			want := "stele " + name + ": flag provided but not defined: -conjure\n"

			if code != command.ExitUsage || stderr.String() != want || stdout.Len() != 0 {
				t.Fatalf("exit = %d, stdout %q, stderr %q, want %d and %q",
					code, stdout.String(), stderr.String(), command.ExitUsage, want)
			}
		})
	}
}
