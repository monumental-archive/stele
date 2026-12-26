package command_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// failsOnce fails its first write and takes every one after.
type failsOnce struct {
	bytes.Buffer

	failed bool
}

func (w *failsOnce) Write(p []byte) (int, error) {
	if !w.failed {
		w.failed = true

		return 0, errors.New("the first write failed")
	}

	w.Buffer.Write(p)

	return len(p), nil
}

// TestLatchWritesUntilAWriteFails: a line gets its newline and text is
// written as it is; after a failure nothing more is written, and the
// first failure is the one kept.
func TestLatchWritesUntilAWriteFails(t *testing.T) {
	t.Parallel()

	var said bytes.Buffer

	out := command.NewLatch(&said)
	out.Logf("%d of %s", 2, "them")
	out.Print([]byte("50%\n"))

	if said.String() != "2 of them\n50%\n" || out.Err != nil {
		t.Errorf("wrote %q, %v", said.String(), out.Err)
	}

	broken := &failsOnce{}
	out = command.NewLatch(broken)
	out.Logf("one")
	out.Logf("two")
	out.Print([]byte("three"))

	if broken.Len() != 0 || out.Err == nil || out.Err.Error() != "the first write failed" {
		t.Errorf("after a failed write: wrote %q, %v", broken.String(), out.Err)
	}
}

// TestOutcome: a broken stream outranks how the command ended.
func TestOutcome(t *testing.T) {
	t.Parallel()

	refused := errors.New("refused")

	whole := command.NewLatch(&bytes.Buffer{})
	if err := whole.Outcome(nil); err != nil {
		t.Errorf("Outcome(nil) = %v", err)
	}

	if err := whole.Outcome(refused); !errors.Is(err, refused) {
		t.Errorf("Outcome = %v, want the command's own error", err)
	}

	broken := command.NewLatch(clitest.FailWriter{})
	broken.Logf("lost")

	got := clitest.Ended(t.Context(), broken.Outcome(refused))
	if got.Code != command.ExitIO || got.Stderr != "sink closed\n" {
		t.Errorf("exit = %d, stderr %q, want %d and the stream's failure", got.Code, got.Stderr, command.ExitIO)
	}
}
