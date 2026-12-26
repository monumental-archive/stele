// What a derive does with an input it cannot use, and with a stream
// that breaks while it says so.

package derivecmd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/command"
)

// TestDeriveVersionPrereleaseBase: a namespace whose latest release is
// a prerelease has no base to measure a bump from — the refusal names
// it rather than inventing one.
func TestDeriveVersionPrereleaseBase(t *testing.T) {
	hist := releaseHistory()
	hist.tags = []string{"v1.0.0-rc.1"}
	e := newDeriveTestEnv(t)
	withHistory(e, hist, nil)

	var stdout, stderr bytes.Buffer

	code := runDeriveIn(t, e, []string{"version", "--git-dir", "."}, &stdout, &stderr)
	if code != command.ExitRefused || !strings.Contains(stderr.String(), "prerelease") {
		t.Fatalf("derive = %d, stderr %q — want the prerelease refusal", code, stderr.String())
	}
}

// TestDeriveStreamGuardsOverAFailingHistory sweeps the two derive
// modes' refusal writes, which only exist once the derivation itself
// has failed.
func TestDeriveStreamGuardsOverAFailingHistory(t *testing.T) {
	t.Run("version", func(t *testing.T) {
		hist := releaseHistory()
		hist.tagsErr = errors.New("git said no")
		e := newDeriveTestEnv(t)
		withHistory(e, hist, nil)
		e.sweep(t, []string{"derive", "version", "--git-dir", "."})
	})

	t.Run("notes", func(t *testing.T) {
		hist := releaseHistory()
		hist.tagsErr = errors.New("git said no")
		e := newDeriveTestEnv(t)
		withHistory(e, hist, nil)
		e.sweep(t, []string{"derive", "notes", "--git-dir", "."})
	})

	t.Run("a passing notes render", func(t *testing.T) {
		e := newDeriveTestEnv(t)
		withHistory(e, releaseHistory(), nil)
		e.sweep(t, []string{"derive", "notes", "--git-dir", "."})
	})

	t.Run("a passing version derivation", func(t *testing.T) {
		e := newDeriveTestEnv(t)
		withHistory(e, releaseHistory(), nil)
		e.sweep(t, []string{"derive", "version", "--git-dir", "."})
	})
}

// TestNotesRenderRefusals walks the notes mode's own guards: an ordering the
// groups contradict, a release date the history cannot supply, and a
// changelog path that cannot be written.
func TestNotesRenderRefusals(t *testing.T) {
	t.Run("an ordering that names a heading twice", func(t *testing.T) {
		got := runNotes(t, releaseHistory(), "--group-order", "Added,Added")
		if got.code != command.ExitRefused || !strings.Contains(got.stderr, "ordered twice") {
			t.Fatalf("code = %d, stderr %q — want the ordering refusal", got.code, got.stderr)
		}
	})

	t.Run("a history that cannot date the release", func(t *testing.T) {
		hist := releaseHistory()
		hist.timeErr = errors.New("no committer date")

		got := runNotes(t, hist)
		if got.code != command.ExitRefused || !strings.Contains(got.stderr, "no committer date") {
			t.Fatalf("code = %d, stderr %q — want the date refusal", got.code, got.stderr)
		}
	})

	t.Run("a changelog path that cannot be written", func(t *testing.T) {
		absent := filepath.Join(t.TempDir(), "absent", "CHANGELOG.md")

		got := runNotes(t, releaseHistory(), "--changelog", absent)
		if got.code != command.ExitRefused || !strings.Contains(got.stderr, "CHANGELOG.md") {
			t.Fatalf("code = %d, stderr %q — want the write refusal", got.code, got.stderr)
		}
	})
}

// TestDeriveSBOMStreamGuards sweeps the sbom mode's refusal write,
// which exists only once the derivation itself has failed.
func TestDeriveSBOMStreamGuards(t *testing.T) {
	notABinary := filepath.Join(t.TempDir(), "not-a-binary")
	if err := os.WriteFile(notABinary, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	newDeriveTestEnv(t).sweep(t, []string{"derive", "sbom", notABinary})
}
