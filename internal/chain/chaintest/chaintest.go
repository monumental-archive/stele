// Package chaintest builds chain histories for tests from what a test
// states: a first-parent line and the notes on it.
//
// Imported only by tests; nothing in the binary reaches it.
package chaintest

import (
	"maps"
	"slices"

	"github.com/monumental-archive/stele/internal/chain"
)

// Line builds the history of one first-parent line, newest first: it
// starts at start, each revision's parent is the next one named, and
// the last is the root. The ledger lists the notes in revision order.
//
// It returns the constructor's own pair, so a scripted
// verify.HistorySource answers with it directly.
func Line(notes map[string][]byte, start string, older ...string) (*chain.History, error) {
	parents := map[string]string{}
	last := start

	for _, rev := range older {
		parents[last] = rev
		last = rev
	}

	parents[last] = ""

	ledger := make([]chain.Noted, 0, len(notes))
	for _, rev := range slices.Sorted(maps.Keys(notes)) {
		ledger = append(ledger, chain.Noted{Rev: rev, Note: notes[rev]})
	}

	return chain.NewHistory(start, parents, ledger)
}
