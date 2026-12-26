// The output-stream guards of the verb's dispatch and its usage
// refusals, swept: each write has its own.

package derivecmd

import (
	"testing"
)

// TestDeriveStreamGuards sweeps the derive verb: its dispatch, and the
// two modes' refusals.
func TestDeriveStreamGuards(t *testing.T) {
	t.Run("no mode", func(t *testing.T) {
		newDeriveTestEnv(t).sweep(t, []string{"derive"})
	})

	t.Run("an unknown mode", func(t *testing.T) {
		newDeriveTestEnv(t).sweep(t, []string{"derive", "conjure"})
	})

	t.Run("version without a clone", func(t *testing.T) {
		newDeriveTestEnv(t).sweep(t, []string{"derive", "version"})
	})

	t.Run("notes without a clone", func(t *testing.T) {
		newDeriveTestEnv(t).sweep(t, []string{"derive", "notes"})
	})

	t.Run("sbom without a binary", func(t *testing.T) {
		newDeriveTestEnv(t).sweep(t, []string{"derive", "sbom"})
	})
}
