// Package placeholdertest builds templated policy values for tests that
// state a section directly instead of loading a document.
//
// Imported only by tests; nothing in the binary reaches it.
package placeholdertest

import (
	"testing"

	"github.com/monumental-archive/stele/internal/placeholder"
)

// Repository is the value a document stating text decodes to. The empty
// text is the zero value: a field no document stated.
func Repository(t *testing.T, text string) placeholder.Repository {
	t.Helper()

	var r placeholder.Repository
	if err := r.UnmarshalText([]byte(text)); err != nil {
		t.Fatal(err)
	}

	return r
}
