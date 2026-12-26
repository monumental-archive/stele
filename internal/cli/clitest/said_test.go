package clitest_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/tbtest"
)

// TestSaid: the code and both streams are held, with what differs
// between runs named, and a run that said otherwise is shown beside its
// golden.
func TestSaid(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "said.golden")
	golden := "exit 4\n--- stdout\nread DIR/a\n--- stderr\nblind\n"

	if err := os.WriteFile(path, []byte(golden), command.OwnerRW); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name string
		got  clitest.Ran
		said []string
	}{
		{name: "the same", got: clitest.Ran{Code: 4, Stdout: "read /tmp/1/a\n", Stderr: "blind\n"}},
		{
			name: "a higher code", got: clitest.Ran{Code: 5, Stdout: "read /tmp/1/a\n", Stderr: "blind\n"},
			said: []string{"the run said\nexit 5\n--- stdout\nread DIR/a\n--- stderr\nblind\n\nwant\n" + golden},
		},
		{
			name: "a lower code", got: clitest.Ran{Code: 1, Stdout: "read /tmp/1/a\n", Stderr: "blind\n"},
			said: []string{"the run said\nexit 1\n--- stdout\nread DIR/a\n--- stderr\nblind\n\nwant\n" + golden},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := tbtest.Refused(t, "", func(tb testing.TB) { tb.Helper(); clitest.Said(tb, tt.got, path, "/tmp/1", "DIR") })
			if !slices.Equal(got.Said, tt.said) || got.Blamed != "" {
				t.Errorf("Said refused %+v, want %q at the call", got, tt.said)
			}
		})
	}
}
