// Fuzz targets for the readers of a git note: whoever can push the notes
// ref writes these bytes, and they are read before any signature over
// them is checked. The seed is one link of this repository's own ledger.

package chain_test

import (
	"encoding/base64"
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/dsse"
	"github.com/monumental-archive/stele/internal/testfile"
)

const recordedNote = "testdata/note-1edb12c.json.published"

func FuzzChainRead(f *testing.F) {
	f.Add(testfile.Read(f, recordedNote))
	f.Add([]byte("scaffolding, not a link\n"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, _, err := chain.Read(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

// FuzzAttested: what a link's provenance half says, given to the readers
// of the statement in it. The note carries it as base64, which no
// mutation of the note's own bytes gets through.
func FuzzAttested(f *testing.F) {
	link, _, err := chain.Read(testfile.Read(f, recordedNote))
	if err != nil {
		f.Fatal(err)
	}

	statement, err := dsse.DecodeBase64(*link.Provenance.Statement)
	if err != nil {
		f.Fatal(err)
	}

	f.Add(statement)

	f.Fuzz(func(_ *testing.T, data []byte) {
		statement := base64.StdEncoding.EncodeToString(data)
		note := &chain.Note{Provenance: &chain.Envelope{Statement: &statement}}

		stmt, pred, err := note.Attested()
		if err != nil {
			return // a refusal is an answer; only a panic is a finding
		}

		for _, sub := range stmt.Subject {
			if _, err := chain.SourceRefs(sub); err != nil {
				return
			}
		}

		if _, _, err := pred.Ledger(); err != nil {
			return
		}
	})
}
