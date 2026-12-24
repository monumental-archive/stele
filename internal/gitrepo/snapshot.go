package gitrepo

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/monumental-archive/stele/internal/chain"
)

// Snapshot reads the history that starts at a ref or a full revision,
// as it stands now: the commit, its first-parent line back to a root,
// and every note on notesRef, the ledger of the branch it is read for.
// All of it is read here, so a walk costs the same few processes
// however long the chain is, and a caller that wrote a note and wants
// it in the history takes a new one.
func (r *Repo) Snapshot(ctx context.Context, ref, notesRef string) (*chain.History, error) {
	start, err := r.Tip(ctx, ref)
	if err != nil {
		return nil, err
	}

	out, err := r.git(ctx, "rev-list", "--first-parent", "--parents", start)
	if err != nil {
		return nil, fmt.Errorf("gitrepo: first-parent line of %s: %w", start, err)
	}

	parents, err := parseFirstParents(out)
	if err != nil {
		return nil, err
	}

	// An absent ledger is a history with no notes.
	ledger, _, err := r.ChainNotes(ctx, notesRef)
	if err != nil {
		return nil, err
	}

	return chain.NewHistory(start, parents, ledger)
}

// parseFirstParents reads `rev-list --first-parent --parents`: one
// line per commit on the line, the commit and then every parent it
// has, first parent first, so a root is a line of one field.
func parseFirstParents(out []byte) (map[string]string, error) {
	parents := map[string]string{}

	for line := range strings.Lines(string(out)) {
		revs := strings.Fields(line)
		//mutants:equivalent conditional_binary a length is never negative, so <= 0 is == 0
		if len(revs) == 0 || slices.ContainsFunc(revs, func(rev string) bool { return !revRE.MatchString(rev) }) {
			return nil, fmt.Errorf("gitrepo: rev-list line %q is not a commit and its parents", strings.TrimSpace(line))
		}

		first := ""
		//mutants:equivalent conditional_binary the refusal above has returned for length 0, so != 1 is > 1
		if len(revs) > 1 {
			first = revs[1]
		}

		parents[revs[0]] = first
	}

	return parents, nil
}
