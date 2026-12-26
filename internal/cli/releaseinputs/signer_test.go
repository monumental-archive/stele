package releaseinputs_test

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/releaseinputs"
	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/workflow"
)

// TestExpandSigner: a role names each repository's own workflow, so it
// needs one named; a literal is itself for any.
func TestExpandSigner(t *testing.T) {
	t.Parallel()

	const (
		literal = "acme/signer/.github/workflows/sign.yml"
		role    = "{owner}/signer/.github/workflows/sign-{repo}.yml"
		unnamed = `the policy's signer workflow "` + role + `" is a role, so --repo owner/repo must say whose`
	)

	for _, tt := range []struct{ signer, repo, want, refused string }{
		{signer: literal, want: literal},
		{signer: literal, repo: "acme", want: literal},
		{signer: literal, repo: "umbrella/widget", want: literal},
		{signer: role, repo: "umbrella/widget", want: "umbrella/signer/.github/workflows/sign-widget.yml"},
		{signer: role, refused: unnamed},
		{signer: role, repo: "acme", refused: unnamed},
		{signer: role, repo: "/widget", refused: unnamed},
		{signer: role, repo: "acme/", refused: unnamed},
		{signer: role, repo: "acme/widget/extra", refused: unnamed},
		{signer: role, repo: "/widget/extra", refused: unnamed},
	} {
		t.Run(tt.signer+" for "+tt.repo, func(t *testing.T) {
			t.Parallel()

			doc, err := policyfile.Load([]byte(strings.Replace(clitest.Policy, literal, tt.signer, 1)))
			if err != nil {
				t.Fatal(err)
			}

			got, err := releaseinputs.ExpandSigner(doc.Verify(), tt.repo)
			if got != tt.want || refusal(err) != tt.refused {
				t.Errorf("ExpandSigner = %q, %v, want %q, %q", got, err, tt.want, tt.refused)
			}
		})
	}
}

// TestReadWorkflowDir: the directory's own workflow files in name order,
// and nothing beneath it, beside it or linked into it.
func TestReadWorkflowDir(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clitest.WriteTree(t, dir, map[string]string{
		"release.yaml": "the release", "ci.yml": "the gate", "README.md": "prose",
		"nested/ci.yml": "beneath", "nested.yml/ci.yml": "beneath", "linked.yml": "elsewhere",
	})
	clitest.LinkOut(t, filepath.Join(dir, "linked.yml"))

	got, err := releaseinputs.ReadWorkflowDir("--workflows", dir)
	want := []workflow.File{
		{Name: "ci.yml", Content: []byte("the gate")}, {Name: "release.yaml", Content: []byte("the release")},
	}

	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("ReadWorkflowDir = %q, %v, want %q", got, err, want)
	}
}

// TestReadWorkflowDirRefusals: a workflow file that cannot be read is a
// refusal, never a file skipped — skipping it could drop the one call
// that disagrees.
func TestReadWorkflowDirRefusals(t *testing.T) {
	t.Parallel()

	const flag = "reading the workflows (--signer-workflows): "

	dir := t.TempDir()
	clitest.WriteTree(t, dir, map[string]string{
		"locked-file/ci.yml": "", "locked-file/z.yml": "", "unlisted/ci.yml": "", "file": "",
	})
	lock(t, filepath.Join(dir, "locked-file", "ci.yml"), 0)
	// Opened, and not entered.
	lock(t, filepath.Join(dir, "unlisted"), 0o400)

	for name, want := range map[string]string{
		"absent":      flag + "open DIR/absent: no such file or directory",
		"locked-file": flag + "reading DIR/locked-file/ci.yml: openat ci.yml: permission denied",
		"unlisted":    flag + "listing them: openat .: permission denied",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := releaseinputs.ReadWorkflowDir("--signer-workflows", filepath.Join(dir, name))
			if want = strings.ReplaceAll(want, "DIR", dir); refusal(err) != want {
				t.Errorf("ReadWorkflowDir = %q, %v, want %q", got, err, want)
			}
		})
	}
}
