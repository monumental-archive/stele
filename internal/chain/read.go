// This file: the one reader of a note. What a chain link is, what it
// attests and where a chain begins are asked here and nowhere else, so
// the walk, the emitter and the audits cannot answer differently.

package chain

import (
	"cmp"
	"errors"
	"fmt"
	"strings"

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

// Attested reads what a validated link's provenance half says: its
// statement, and the predicate that statement carries. Whether anybody
// signed it is the caller's to prove.
func (n *Note) Attested() (*intoto.Statement, *Predicate, error) {
	raw, err := dsse.DecodeBase64(*n.Provenance.Statement)
	if err != nil {
		return nil, nil, fmt.Errorf("chain: provenance statement: %w", err)
	}

	stmt, err := jsonx.DecodeBytes[intoto.Statement](raw)
	if err != nil {
		return nil, nil, fmt.Errorf("chain: provenance statement: %w", err)
	}

	pred, err := jsonx.DecodeBytes[Predicate](stmt.Predicate)
	if err != nil {
		return nil, nil, fmt.Errorf("chain: provenance predicate: %w", err)
	}

	return stmt, pred, nil
}

// Ledger reads a validated link's ledger interpretation out of its
// provenance half: the previous link, or genesis.
func (n *Note) Ledger() (*Pointer, bool, error) {
	_, pred, err := n.Attested()
	if err != nil {
		return nil, false, err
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

// SourceRefsKey is the subject annotation naming the refs a statement
// speaks for.
const SourceRefsKey = "sourceRefs"

// SourceRefs reads the refs one subject says it speaks for.
func SourceRefs(sub intoto.ResourceDescriptor) ([]string, error) {
	if len(sub.Annotations) == 0 {
		return nil, errors.New("the subject carries no sourceRefs")
	}

	annotations, err := jsonx.DecodeBytes[map[string]jsonx.Raw](sub.Annotations)
	if err != nil {
		return nil, fmt.Errorf("annotations: %w", err)
	}

	raw, ok := (*annotations)[SourceRefsKey]
	if !ok {
		return nil, errors.New("the subject carries no sourceRefs")
	}

	refs, err := jsonx.DecodeBytes[[]string](raw)
	if err != nil {
		return nil, fmt.Errorf("sourceRefs: %w", err)
	}

	return *refs, nil
}

// AttestsRef requires a link to attest exactly one branch, named by its
// full ref: the provenance predicate's ref, and the sourceRefs of every
// statement given, name it and nothing else. A link another branch's
// emission signed fails here, however valid its signatures: the
// controls it records are the other branch's.
func AttestsRef(rev, ref string, pred *Predicate, stmts ...*intoto.Statement) error {
	var attested [][]string

	if pred.Ref == nil {
		attested = append(attested, nil)
	} else {
		attested = append(attested, []string{*pred.Ref})
	}

	for _, stmt := range stmts {
		for _, sub := range stmt.Subject {
			refs, err := SourceRefs(sub)
			if err != nil {
				return fmt.Errorf("link at %s: %w", rev, err)
			}

			attested = append(attested, refs)
		}
	}

	for _, refs := range attested {
		if len(refs) != 1 || refs[0] != ref {
			return fmt.Errorf("link at %s attests %s, not %s", rev, cmp.Or(strings.Join(refs, ", "), "no ref"), ref)
		}
	}

	return nil
}
