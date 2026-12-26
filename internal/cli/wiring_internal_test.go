// The production wiring itself: the constructors every other test
// replaces, plus the adapters between this layer and the trust
// boundary. Nothing here is a stand-in — the trusted roots and
// bundles are upstream's own signed material, and the git repository
// is a real one — because a constructor proven only through its fake
// proves the fake.

package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/standin"
)

// gitWorld builds a real one-commit repository — the git boundary is
// what the openers open, and a fake git here would leave them
// untested.
func gitWorld(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()

	git := func(args ...string) {
		t.Helper()

		cmd := exec.CommandContext(t.Context(), "git",
			append([]string{"-C", dir}, args...)...)
		// gitrepo.Env, never os.Environ: a hook exporting GIT_DIR
		// overrides -C outright, and a fixture that inherited one
		// commits its scratch history onto the real branch (#101).
		cmd.Env = gitrepo.Env(
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
		)

		var out bytes.Buffer

		cmd.Stdout, cmd.Stderr = &out, &out

		if err := cmd.Run(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out.String())
		}
	}

	git("init", "-q", "-b", "main")

	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}

	git("add", "f")
	git("commit", "-q", "-m", "one")

	return dir
}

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
