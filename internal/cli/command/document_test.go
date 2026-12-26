package command_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// TestWrittenDocumentReportsItsFailure: the one writer, on a path whose
// directory does not exist, returns an error naming the flag.
func TestWrittenDocumentReportsItsFailure(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "absent", "doc.json")

	err := command.WriteDoc("--facts-out", path, command.OwnerRW, command.Verbatim([]byte("{}")))
	if want := "--facts-out: open " + path + ": no such file or directory"; err == nil || err.Error() != want {
		t.Fatalf("WriteDoc = %v, want %q", err, want)
	}
}

// TestAWrittenDocumentKeepsItsMode: a document is created with the mode
// its writer asked for, and holds the bytes it was given and none of
// what was there.
func TestAWrittenDocumentKeepsItsMode(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "doc.json")

	for _, content := range []string{`{"the": "first"}`, "{}"} {
		if err := command.WriteDoc("--out", path, command.OwnerRW, command.Verbatim([]byte(content))); err != nil {
			t.Fatal(err)
		}

		if got := clitest.MustRead(t, path); got != content {
			t.Errorf("content = %q, want %q", got, content)
		}
	}

	if got := modeOf(t, path); got != "-rw-------" {
		t.Errorf("mode = %s, want the owner's alone", got)
	}

	// A document handed on is as readable as any file the process makes.
	shared, plain := path+".shared", path+".plain"
	if err := command.WriteDoc("--out", shared, command.SharedRW, command.Verbatim(nil)); err != nil {
		t.Fatal(err)
	}

	f, err := os.Create(plain)
	if err != nil {
		t.Fatal(err)
	}

	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	if got, want := modeOf(t, shared), modeOf(t, plain); got != want {
		t.Errorf("mode = %s, want %s, the umask's word", got, want)
	}
}

// modeOf is a file's mode as ls writes it.
func modeOf(t *testing.T, path string) string {
	t.Helper()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	return info.Mode().String()
}

// TestADocumentThatWillNotRender: the encoder's own failure is
// reported, naming the flag like one that could not be placed.
func TestADocumentThatWillNotRender(t *testing.T) {
	t.Parallel()

	torn := errors.New("torn")

	err := command.WriteDoc("--out", filepath.Join(t.TempDir(), "doc.json"), command.OwnerRW,
		func(io.Writer) error { return torn })
	if !errors.Is(err, torn) || err.Error() != "--out: torn" {
		t.Fatalf("WriteDoc = %v, want the encoder's failure under the flag", err)
	}
}

// TestADocumentTheDiskRefuses: a file that is closed under the writer
// cannot be closed again, and what was written is not vouched for.
func TestADocumentTheDiskRefuses(t *testing.T) {
	t.Parallel()

	err := command.WriteDoc("--out", filepath.Join(t.TempDir(), "doc.json"), command.OwnerRW, func(w io.Writer) error {
		f, ok := w.(*os.File)
		if !ok {
			return errors.New("not a file")
		}

		return f.Close()
	})
	if !errors.Is(err, os.ErrClosed) || !strings.HasPrefix(err.Error(), "--out: ") {
		t.Fatalf("WriteDoc = %v, want the close failure under the flag", err)
	}
}

// TestVerbatimSaysTheWriteFailed: a rendered document that will not go
// out is a failure of the write.
func TestVerbatimSaysTheWriteFailed(t *testing.T) {
	t.Parallel()

	err := command.Verbatim([]byte("{}"))(clitest.FailWriter{})
	if err == nil || err.Error() != "write: sink closed" {
		t.Fatalf("Verbatim = %v, want the write's failure", err)
	}
}

// TestWriteJSONDoc: a document goes to the file --out names, or to the
// stream, whose failure is the latch's to keep.
func TestWriteJSONDoc(t *testing.T) {
	t.Parallel()

	doc := map[string]int{"answer": 42}

	t.Run("a file", func(t *testing.T) {
		t.Parallel()

		var stream bytes.Buffer

		path := filepath.Join(t.TempDir(), "doc.json")
		out := command.NewLatch(io.Discard)

		if err := command.WriteJSONDoc(path, doc, &stream, out); err != nil || out.Err != nil {
			t.Fatalf("WriteJSONDoc = %v, %v", err, out.Err)
		}

		if got := clitest.MustRead(t, path); got != "{\"answer\":42}\n" || stream.Len() != 0 {
			t.Errorf("the file holds %q and the stream %q", got, stream.String())
		}
	})

	t.Run("a file that cannot be placed", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "absent", "doc.json")
		want := "derive: --out: open " + path + ": no such file or directory"

		err := command.WriteJSONDoc(path, doc, io.Discard, command.NewLatch(io.Discard))
		if err == nil || err.Error() != want {
			t.Errorf("WriteJSONDoc = %v, want %q", err, want)
		}
	})

	t.Run("the stream", func(t *testing.T) {
		t.Parallel()

		var stream bytes.Buffer

		out := command.NewLatch(io.Discard)
		if err := command.WriteJSONDoc("", doc, &stream, out); err != nil || out.Err != nil {
			t.Fatalf("WriteJSONDoc = %v, %v", err, out.Err)
		}

		if stream.String() != "{\"answer\":42}\n" {
			t.Errorf("the stream holds %q", stream.String())
		}
	})

	t.Run("a stream that fails", func(t *testing.T) {
		t.Parallel()

		out := command.NewLatch(io.Discard)
		if err := command.WriteJSONDoc("", doc, clitest.FailWriter{}, out); err != nil {
			t.Fatalf("WriteJSONDoc = %v, want the failure left to the latch", err)
		}

		if out.Err == nil || !strings.Contains(out.Err.Error(), "sink closed") {
			t.Errorf("the latch holds %v, want the stream's failure", out.Err)
		}
	})

	t.Run("after a failure", func(t *testing.T) {
		t.Parallel()

		var stream bytes.Buffer

		out := command.NewLatch(clitest.FailWriter{})
		out.Logf("lost")

		if err := command.WriteJSONDoc("", doc, &stream, out); err != nil || stream.Len() != 0 {
			t.Errorf("WriteJSONDoc = %v, the stream holds %q, want nothing more written", err, stream.String())
		}
	})
}
