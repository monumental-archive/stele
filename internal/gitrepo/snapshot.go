package gitrepo

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
)

// Snapshot is one history as it stood when it was read: a commit, its
// first-parent line back to a root, and every note on the notes ref.
// It is the history a chain walk reads. Nothing in it goes back to
// git, so a walk costs the same few processes however long the chain
// is, and nothing in it changes: a caller that wrote a note and wants
// it in the history takes a new one. Constructor: Repo.Snapshot.
type Snapshot struct {
	start string
	// parents is the first parent of every revision on the line, ""
	// at its root.
	parents map[string]string
	// noted is every revision carrying a note, in the order git keeps
	// them; notes is those notes by revision.
	noted []string
	notes map[string][]byte
}

// Snapshot reads the history that starts at a ref or a full revision.
func (r *Repo) Snapshot(ref string) (*Snapshot, error) {
	if r.notesRef == "" {
		return nil, errNoLedger
	}

	start, err := r.Tip(ref)
	if err != nil {
		return nil, err
	}

	out, err := r.git("rev-list", "--first-parent", "--parents", start)
	if err != nil {
		return nil, fmt.Errorf("gitrepo: first-parent line of %s: %w", start, err)
	}

	parents, err := parseFirstParents(out)
	if err != nil {
		return nil, err
	}

	ledger, err := r.ChainNotes()
	if err != nil {
		return nil, err
	}

	s := &Snapshot{
		start:   start,
		parents: parents,
		noted:   make([]string, 0, len(ledger)),
		notes:   make(map[string][]byte, len(ledger)),
	}

	for _, n := range ledger {
		s.noted = append(s.noted, n.Rev)
		s.notes[n.Rev] = n.Note
	}

	return s, nil
}

// parseFirstParents reads `rev-list --first-parent --parents`: one
// line per commit on the line, the commit and then every parent it
// has, first parent first, so a root is a line of one field.
func parseFirstParents(out []byte) (map[string]string, error) {
	parents := map[string]string{}

	for line := range strings.Lines(string(out)) {
		revs := strings.Fields(line)
		if len(revs) == 0 || slices.ContainsFunc(revs, func(rev string) bool { return !revRE.MatchString(rev) }) {
			return nil, fmt.Errorf("gitrepo: rev-list line %q is not a commit and its parents", strings.TrimSpace(line))
		}

		first := ""
		if len(revs) > 1 {
			first = revs[1]
		}

		parents[revs[0]] = first
	}

	return parents, nil
}

// Start is the revision the history starts from.
func (s *Snapshot) Start() string { return s.start }

// Parent returns the first parent of a revision on the line, "" at its
// root. A revision that is not on the line is refused by name: "" says
// root, and an unknown revision is not one.
func (s *Snapshot) Parent(rev string) (string, error) {
	parent, ok := s.parents[rev]
	if !ok {
		return "", fmt.Errorf("gitrepo: %s is not on the first-parent line of %s", rev, s.start)
	}

	return parent, nil
}

// Note returns the note on any revision, its bytes exactly as stored,
// or nil when it has none. Every note was read, so nil is certain.
func (s *Snapshot) Note(rev string) []byte { return bytes.Clone(s.notes[rev]) }

// Noted lists every revision carrying a note.
func (s *Snapshot) Noted() []string { return slices.Clone(s.noted) }
