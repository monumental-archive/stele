package clitest_test

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/tbtest"
)

// weigh is a command with one mode, and flags of its own.
func weigh(e *command.Env) *command.Node {
	flags := func(name string) command.RunFunc {
		return func(_ context.Context, args []string) error {
			fs := flag.NewFlagSet(name, flag.ContinueOnError)
			fs.String("scale", "kitchen", "the scale")

			return e.Parse(fs, args)
		}
	}

	return &command.Node{
		Name: "weigh", Noun: command.NounMode, About: "weigh one", Flags: flags("weigh"),
		Subs: []*command.Node{{Name: "ox", About: "the heavy one", Run: flags("weigh ox")}},
	}
}

// TestHelp: each of the three texts is held to its golden, and one that
// differs is named beside both.
func TestHelp(t *testing.T) {
	t.Parallel()

	goldens := map[string]string{
		"synopsis": "  stele weigh <mode>     weigh one\n    ox  the heavy one\n\n",
		"ox":       "Usage of weigh ox:\n  -scale string\n        the scale (default \"kitchen\")\n",
		"flags":    "Usage of weigh:\n  -scale string\n        the scale (default \"kitchen\")\n",
	}

	// A golden is stale whichever way the two texts sort.
	for _, tt := range []struct{ stale, text string }{
		{}, {"synopsis", "old"}, {"ox", "old"}, {"flags", "old"}, {"ox", ""},
	} {
		t.Run(fmt.Sprintf("%s as %q", tt.stale, tt.text), func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()

			var want []string

			for name, text := range goldens {
				if name == tt.stale {
					want = []string{name + " of weigh =\n" + text + "\nwant\n" + tt.text}
					text = tt.text
				}

				if err := os.WriteFile(filepath.Join(dir, name+".golden"), []byte(text), command.OwnerRW); err != nil {
					t.Fatal(err)
				}
			}

			got := tbtest.Refused(t, t.TempDir(), func(tb testing.TB) { tb.Helper(); clitest.Help(tb, weigh, dir) })
			if !slices.Equal(got.Said, want) || got.Blamed != "" {
				t.Errorf("Help refused %q in %q, want %q at the call", got.Said, got.Blamed, want)
			}
		})
	}
}

// TestHelpOfABareCommand: a command with no mode and no flags has a
// synopsis alone.
func TestHelpOfABareCommand(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	synopsis := echo(clitest.NewEnv(t)).Synopsis()

	if err := os.WriteFile(filepath.Join(dir, "synopsis.golden"), []byte(synopsis), command.OwnerRW); err != nil {
		t.Fatal(err)
	}

	clitest.Help(t, echo, dir)
}
