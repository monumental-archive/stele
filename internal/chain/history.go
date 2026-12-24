// This file: the history a chain walk reads, as a value. Git builds
// one, a test builds one the same way, and the walks take it.

package chain

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
)

// Noted is one revision and the note on it.
//
// Note is the blob's BYTES, exactly as stored, and the type says so
// (stele#193): the ledger's noteSha256 covers the blob, not a reading
// of it. A note is whatever git stores at that path: chain links are
// JSON, and the same ledgers carry plain-text scaffolding notes beside
// them. Every consumer takes these bytes and decides for itself whether
// they parse (a link) or not (scaffolding); none may assume.
type Noted struct {
	Rev  string
	Note []byte
}

// History is one branch's history as it stood when it was read: a
// revision, its first-parent line, and every note on that branch's
// ledger, whether or not the note's revision is on the line. It
// resolves no ref, reads nothing and never changes, so a walk judges
// one state from start to end. Constructor: NewHistory.
type History struct {
	start string
	// parents is the first parent of every revision on the line, ""
	// at its root.
	parents map[string]string
	// noted is every revision carrying a note, in the order the ledger
	// lists them; notes is those notes by revision.
	noted []string
	notes map[string][]byte
}

// NewHistory builds the history that starts at a revision. parents
// holds the first parent of every revision on the line, "" at its
// root; notes is the ledger in its own order. A start that is not on
// the line is refused.
func NewHistory(start string, parents map[string]string, notes []Noted) (*History, error) {
	if _, ok := parents[start]; !ok {
		return nil, fmt.Errorf("chain: a history cannot start at %q: it is not on the first-parent line given", start)
	}

	h := &History{
		start:   start,
		parents: maps.Clone(parents),
		noted:   make([]string, 0, len(notes)),
		notes:   make(map[string][]byte, len(notes)),
	}

	for _, n := range notes {
		h.put(n.Rev, n.Note)
	}

	return h, nil
}

// WithNote returns the history as it would stand with a note on a
// revision; the receiver is unchanged. A revision already noted keeps
// its place in Noted and takes the new bytes, and a new one is listed
// last.
func (h *History) WithNote(rev string, note []byte) *History {
	next := &History{
		start:   h.start,
		parents: h.parents,
		noted:   slices.Clone(h.noted),
		notes:   maps.Clone(h.notes),
	}
	next.put(rev, note)

	return next
}

// Start is the revision the history starts from.
func (h *History) Start() string { return h.start }

// Parent returns the first parent of a revision on the line, "" at its
// root. A revision that is not on the line is refused by name: "" says
// root, and an unknown revision is not one.
func (h *History) Parent(rev string) (string, error) {
	parent, ok := h.parents[rev]
	if !ok {
		return "", fmt.Errorf("chain: %s is not on the first-parent line of %s", rev, h.start)
	}

	return parent, nil
}

// Note returns the note on any revision, its bytes exactly as stored,
// or nil when it has none. Every note was read, so nil is certain.
func (h *History) Note(rev string) []byte { return bytes.Clone(h.notes[rev]) }

// Link reads the note on a revision as a chain link, through Read: ok
// is false when the revision carries no note, or one that is not a link.
func (h *History) Link(rev string) (*Note, bool, error) {
	link, ok, err := Read(h.notes[rev])
	if err != nil {
		return nil, false, fmt.Errorf("the note on %s is not a valid link: %w", rev, err)
	}

	return link, ok, nil
}

// Noted lists every revision carrying a note.
func (h *History) Noted() []string { return slices.Clone(h.noted) }

// put lays a note on a revision, listing the revision once.
func (h *History) put(rev string, note []byte) {
	if _, ok := h.notes[rev]; !ok {
		h.noted = append(h.noted, rev)
	}

	h.notes[rev] = bytes.Clone(note)
}
