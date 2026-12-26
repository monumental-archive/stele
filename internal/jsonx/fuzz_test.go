// Fuzz targets for the one reader every JSON document comes through,
// whoever wrote it. Each generic reader is given an open type and a
// closed one, because the type decides which of its refusals a document
// can reach. The seeds are documents other packages recorded.

package jsonx_test

import (
	"errors"
	"testing"

	"github.com/monumental-archive/stele/internal/intoto"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/testfile"
)

// The recorded documents: a statement a build attested, the manifest a
// release published, and the stream a tool wrote.
const (
	statementSeed = "../cli/levelcmd/testdata/monumental-archive-db-latest/index.provenance.json"
	manifestSeed  = "../cli/levelcmd/testdata/iiif-server-0.2.4/evidence-manifest.json.published"
	streamSeed    = "../cargodeny/testdata/iiif-server-advisories.jsonl"
)

func FuzzDecodeBytes(f *testing.F) {
	f.Add(testfile.Read(f, statementSeed))
	f.Add(testfile.Read(f, manifestSeed))
	f.Add(testfile.Read(f, streamSeed))

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, open := jsonx.DecodeBytes[map[string]any](data)

		_, closed := jsonx.DecodeBytes[intoto.Statement](data)
		if err := errors.Join(open, closed); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzDecodeForeign(f *testing.F) {
	f.Add(testfile.Read(f, statementSeed))
	f.Add(testfile.Read(f, manifestSeed))
	f.Add(testfile.Read(f, streamSeed))

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, open := jsonx.DecodeForeign[map[string]any](data)

		_, closed := jsonx.DecodeForeign[intoto.Statement](data)
		if err := errors.Join(open, closed); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzDecodeForeignStream(f *testing.F) {
	f.Add(testfile.Read(f, statementSeed))
	f.Add(testfile.Read(f, streamSeed))

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, open := jsonx.DecodeForeignStream[map[string]any](data)

		_, closed := jsonx.DecodeForeignStream[intoto.Statement](data)
		if err := errors.Join(open, closed); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

// FuzzDecodeVersioned takes the version it wants from the fuzzer too: a
// document and a version that agree are what reach the strict decode.
func FuzzDecodeVersioned(f *testing.F) {
	f.Add(testfile.Read(f, manifestSeed), 5)
	f.Add(testfile.Read(f, statementSeed), 1)

	f.Fuzz(func(_ *testing.T, data []byte, want int) {
		_, open := jsonx.DecodeVersioned[map[string]any](data, want)

		_, closed := jsonx.DecodeVersioned[intoto.Statement](data, want)
		if err := errors.Join(open, closed); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzValue(f *testing.F) {
	f.Add(testfile.Read(f, statementSeed))
	f.Add(testfile.Read(f, manifestSeed))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := jsonx.Value(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzCompact(f *testing.F) {
	f.Add(testfile.Read(f, statementSeed))
	f.Add(testfile.Read(f, manifestSeed))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := jsonx.Compact(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
