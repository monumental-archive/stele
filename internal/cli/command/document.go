// The documents a command writes: placed at the path a flag named, or on
// the stream when none was.

package command

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/monumental-archive/stele/internal/jsonx"
)

// SharedRW is the mode of a document the caller hands on to others: the
// process's umask says who may read it.
const SharedRW = 0o666

// OwnerRW is the mode for files this process stages for itself.
const OwnerRW = 0o600

// WriteDoc places one document at the path flagName was given, created
// with mode when it is not there. A failure names the flag: a tool whose
// job is asserting facts must not report success after failing to write
// what it found, and must say which of its outputs is missing. Every
// document a flag names is written here, so the placement contract is
// stated once; how the command ends over a failure is the caller's to
// say.
func WriteDoc(flagName, path string, mode fs.FileMode, encode func(io.Writer) error) error {
	const create = os.O_WRONLY | os.O_CREATE | os.O_TRUNC

	f, err := os.OpenFile(path, create, mode) //nolint:gosec // G304: the operator named this file
	if err != nil {
		return fmt.Errorf("%s: %w", flagName, err)
	}

	if err := EncodeInto(f, encode); err != nil {
		return fmt.Errorf("%s: %w", flagName, err)
	}

	return nil
}

// EncodeInto encodes one document into a file just created and closes
// it. Both the encode and the close can lose bytes, so they are one
// error.
func EncodeInto(f *os.File, encode func(io.Writer) error) error {
	return errors.Join(encode(f), f.Close())
}

// Verbatim is the encoder of a document already rendered.
func Verbatim(content []byte) func(io.Writer) error {
	return func(w io.Writer) error {
		if _, err := w.Write(content); err != nil {
			return fmt.Errorf("write: %w", err)
		}

		return nil
	}
}

// WriteJSONDoc places one document: the file --out names, or the document
// stream when unnamed. The latch is passed for its error latch alone,
// so a failed document write is the same ExitIO every other stream
// failure is.
func WriteJSONDoc(path string, doc any, stream io.Writer, out *Latch) error {
	if path == "" {
		if out.Err == nil {
			out.Err = jsonx.Encode(stream, doc)
		}

		return nil
	}

	if err := WriteDoc("--out", path, SharedRW, func(w io.Writer) error { return jsonx.Encode(w, doc) }); err != nil {
		return fmt.Errorf("derive: %w", err)
	}

	return nil
}
