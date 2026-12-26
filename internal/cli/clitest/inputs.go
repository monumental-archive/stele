package clitest

import (
	"path/filepath"
	"testing"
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

	WriteTree(tb, dir, map[string]string{
		"policy.json": Policy, "root.json": `{"any": "bytes — the seam swallows them"}`,
		"subjects.sha256": SubjectSHA + "  app.tar.gz\n",
	})

	return Inputs{
		Policy:   filepath.Join(dir, "policy.json"),
		Root:     filepath.Join(dir, "root.json"),
		Subjects: filepath.Join(dir, "subjects.sha256"),
	}
}
