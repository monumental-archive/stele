// The signer the binary runs, which every other test replaces.

package emitcmd

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/standin"
)

// fakeCosign plants a stand-in cosign onto PATH (internal/standin: the
// test binary behind a symlink, never a written script, stele#320).
// Every case here scripts the same signer behaviour: exit zero and
// leave nothing behind.
func fakeCosign(t *testing.T) {
	t.Helper()

	t.Setenv("PATH", standin.Plant(t, "cosign", &standin.Spec{}))
}

// TestCosignSignerGuards covers the signer's remaining guards beside
// the round trip in emit_internal_test.go: preflight against a cosign
// that runs, against none at all, and — the one that matters — a
// cosign that exits ZERO and leaves no bundle behind. A signer that
// reported success there would append an unsigned link.
func TestCosignSignerGuards(t *testing.T) {
	t.Run("preflight accepts a cosign that runs", func(t *testing.T) {
		fakeCosign(t)

		if err := newEmitEnv(clitest.NewEnv(t)).newSigner(t.TempDir()).Check(t.Context()); err != nil {
			t.Fatalf("Check = %v", err)
		}
	})

	t.Run("preflight refuses an absent cosign by name", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())

		if err := newEmitEnv(clitest.NewEnv(t)).newSigner(t.TempDir()).Check(t.Context()); err == nil ||
			!strings.Contains(err.Error(), "not usable on PATH") {
			t.Fatalf("Check = %v, want the preflight refusal", err)
		}
	})

	t.Run("a cosign that writes no bundle refuses", func(t *testing.T) {
		fakeCosign(t)

		if _, err := newEmitEnv(clitest.NewEnv(t)).newSigner(t.TempDir()).Sign(t.Context(), []byte("{}")); err == nil ||
			!strings.Contains(err.Error(), "reading the signed bundle") {
			t.Fatalf("Sign = %v, want the missing-bundle refusal", err)
		}
	})

	t.Run("a staging directory that does not exist refuses", func(t *testing.T) {
		fakeCosign(t)

		signer := newEmitEnv(clitest.NewEnv(t)).newSigner(filepath.Join(t.TempDir(), "absent"))

		if _, err := signer.Sign(t.Context(), []byte("{}")); err == nil ||
			!strings.Contains(err.Error(), "staging the payload") {
			t.Fatalf("Sign = %v, want the staging refusal", err)
		}
	})
}
