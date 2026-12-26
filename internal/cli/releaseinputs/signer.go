// The trusted signer a release states: the workflow the policy names,
// expanded for one repository, and the workflow tree whose `uses:` lines
// pin it. `derive signer-digest` prints the pin and `emit vsa` signs
// over it, so both read it here.

package releaseinputs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/workflow"
)

// ExpandSigner is the policy's signer workflow for one repository: a
// role ({owner}/{repo}/...) names that repository's own workflow, so it
// needs one named; a literal needs none.
func ExpandSigner(p *policy.Policy, repo string) (string, error) {
	signer := p.Trust.Provenance.SignerWorkflow

	owner, name, ok := strings.Cut(repo, "/")
	if signer.Templated() && (!ok || owner == "" || name == "" || strings.Contains(name, "/")) {
		return "", fmt.Errorf("the policy's signer workflow %s is a role, so --repo owner/repo must say whose",
			signer.Quote())
	}

	return signer.For(owner, name), nil
}

// ReadWorkflowDir reads the workflows directory flagName named. The
// platform keeps a repository's workflows in one flat directory, so the
// set is that directory's YAML files and nothing beneath it — in name
// order, which ReadDir already gives.
func ReadWorkflowDir(flagName, dir string) ([]workflow.File, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("reading the workflows (%s): %w", flagName, err)
	}

	files, err := regularWorkflows(root)
	if err = errors.Join(err, root.Close()); err != nil {
		return nil, fmt.Errorf("reading the workflows (%s): %w", flagName, err)
	}

	return files, nil
}

// regularWorkflows is ReadWorkflowDir inside the directory, opened.
func regularWorkflows(root *os.Root) ([]workflow.File, error) {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, fmt.Errorf("listing them: %w", err)
	}

	var files []workflow.File

	for _, e := range entries {
		if !e.Type().IsRegular() || !workflow.IsFileName(e.Name()) {
			continue
		}

		content, err := root.ReadFile(e.Name())
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", filepath.Join(root.Name(), e.Name()), err)
		}

		files = append(files, workflow.File{Name: e.Name(), Content: content})
	}

	return files, nil
}
