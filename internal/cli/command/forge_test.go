package command_test

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/command"
)

// closer closes with err.
type closer struct{ err error }

func (c closer) Close() error { return c.err }

// TestCloseSessionSaysWhatStayed: a session that closed is not
// mentioned, and what one left behind is.
func TestCloseSessionSaysWhatStayed(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		err  error
		want string
	}{
		{name: "closed"},
		{name: "left behind", err: errors.New("removing it: permission denied"), want: "removing it: permission denied\n"},
	} {
		var stderr bytes.Buffer

		command.CloseSession(closer{tt.err}, &stderr)

		if stderr.String() != tt.want {
			t.Errorf("%s: stderr = %q, want %q", tt.name, stderr.String(), tt.want)
		}
	}
}

// TestOpenSnapshot opens a recording, and names the flag that named one
// that is not there.
func TestOpenSnapshot(t *testing.T) {
	t.Parallel()

	s, err := command.OpenSnapshot(t.TempDir())
	if err != nil {
		t.Fatalf("OpenSnapshot = %v", err)
	}

	if err := s.Close(); err != nil {
		t.Errorf("Close = %v", err)
	}

	missing := filepath.Join(t.TempDir(), "gone")
	want := "--snapshot: gh: snapshot: open " + missing + ": no such file or directory"

	if _, err := command.OpenSnapshot(missing); err == nil || err.Error() != want {
		t.Errorf("OpenSnapshot = %v, want %q", err, want)
	}
}
