// This file: the one reader of a note. What a chain link is, what it
// attests and where a chain begins are asked here and nowhere else, so
// the walk, the emitter and the audits cannot answer differently.

package chain

import (
	"errors"
	"fmt"

	"github.com/monumental-archive/stele/internal/dsse"
	"github.com/monumental-archive/stele/internal/intoto"
	"github.com/monumental-archive/stele/internal/jsonx"
)

// Read reads the bytes of one git note. A ledger may carry scaffolding
// beside its links (the seeded activation text), so bytes that are not
// a JSON object carrying `version` are not a link and not an error: ok
// is false. An object that carries `version` claims to be a link, and
// one that Validate refuses is an error, never scaffolding.
func Read(note []byte) (*Note, bool, error) {
	if !claimsToBeALink(note) {
		return nil, false, nil
	}

	link, err := jsonx.DecodeBytes[Note](note)
	if err != nil {
		return nil, false, fmt.Errorf("chain: %w", err)
	}

	if err := link.Validate(); err != nil {
		return nil, false, err
	}

	return link, true, nil
}

// claimsToBeALink reports whether the bytes are a JSON object carrying
// `version`, whatever else it carries.
func claimsToBeALink(note []byte) bool {
	fields, err := jsonx.DecodeForeign[map[string]jsonx.Raw](note)
	if err != nil {
		return false
	}

	_, ok := (*fields)["version"]

	return ok
}

// Ledger reads a validated link's ledger interpretation out of its
// provenance statement: the previous link, or genesis.
func (n *Note) Ledger() (*Pointer, bool, error) {
	raw, err := dsse.DecodeBase64(*n.Provenance.Statement)
	if err != nil {
		return nil, false, fmt.Errorf("chain: provenance statement: %w", err)
	}

	stmt, err := jsonx.DecodeBytes[intoto.Statement](raw)
	if err != nil {
		return nil, false, fmt.Errorf("chain: provenance statement: %w", err)
	}

	pred, err := jsonx.DecodeBytes[Predicate](stmt.Predicate)
	if err != nil {
		return nil, false, fmt.Errorf("chain: provenance predicate: %w", err)
	}

	return pred.Ledger()
}

// Genesis reports whether a validated link founds its chain: the link
// whose ledgerPrev is present and null.
func (n *Note) Genesis() (bool, error) {
	_, genesis, err := n.Ledger()

	return genesis, err
}

// AttestsRevision requires a link's statement to attest exactly this
// revision: at least one subject carries a gitCommit digest, and every
// one that does names rev. Content is judged, never position (the same
// rule as provenance.SourceRevision).
func AttestsRevision(stmt *intoto.Statement, rev string) error {
	found := false

	for i, sub := range stmt.Subject {
		got, ok := sub.Digest[intoto.AlgGitCommit]
		if !ok {
			continue
		}

		if got != rev {
			return fmt.Errorf("subject[%d] attests revision %s, the note sits on %s", i, got, rev)
		}

		found = true
	}

	if !found {
		return errors.New("no subject carries a gitCommit digest — the link attests no revision")
	}

	return nil
}
