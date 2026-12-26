package clitest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/command"
)

// SubjectSHA is the digest of the one subject Inputs names.
const SubjectSHA = "1111111111111111111111111111111111111111111111111111111111111111"

// Inputs is the files a run that judges a release is handed.
type Inputs struct {
	Policy, Root, Subjects string
}

// NewInputs writes them: Policy, a trusted root for a verifier that
// reads none, and a manifest of one subject, app.tar.gz.
func NewInputs(tb testing.TB) Inputs {
	tb.Helper()

	dir := tb.TempDir()

	return Inputs{
		Policy:   Place(tb, filepath.Join(dir, "policy.json"), Policy),
		Root:     Place(tb, filepath.Join(dir, "root.json"), `{"any": "bytes — the seam swallows them"}`),
		Subjects: Place(tb, filepath.Join(dir, "subjects.sha256"), SubjectSHA+"  app.tar.gz\n"),
	}
}

// ownerDir is the mode of a directory a test writes in.
const ownerDir = 0o750

// Place writes content to path, with the directories it lies in, and
// returns path.
func Place(tb testing.TB, path, content string) string {
	tb.Helper()

	if err := os.MkdirAll(filepath.Dir(path), ownerDir); err != nil {
		tb.Fatalf("%v", err)
	}

	if err := os.WriteFile(path, []byte(content), command.OwnerRW); err != nil {
		tb.Fatalf("%v", err)
	}

	return path
}
