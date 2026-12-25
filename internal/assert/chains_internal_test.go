package assert

import (
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
)

// TestFoundedAnswersNothingBesideAnError: a ledger whose link cannot be
// read says neither that a chain was founded nor that none was.
func TestFoundedAnswersNothingBesideAnError(t *testing.T) {
	t.Parallel()

	got, err := founded([]chain.Noted{{Rev: "a revision", Note: []byte(`{"version": 2}`)}})
	if err == nil || got {
		t.Fatalf("founded = %v, %v, want an error and no chain founded", got, err)
	}
}
