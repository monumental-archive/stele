// `derive signer-digest`: the commit a workflow tree pins its trusted
// signer at, derived from the `uses:` lines the platform runs
// (.github#314, stele#392). The tree states the signer once, and the
// digest every verifier pins is read off that statement — no second
// copy exists to drift. The workflow path comes from the verify
// policy's trust.provenance.signerWorkflow, so nothing org-shaped is
// written here; the reading is internal/workflow's, the one reader.

package derivecmd

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/cli/releaseinputs"
	"github.com/monumental-archive/stele/internal/workflow"
)

// deriveSignerDigest is the mode's name in the dispatch vocabulary.
const deriveSignerDigest = "signer-digest"

// signerDigestArgs is everything the mode reads.
type signerDigestArgs struct {
	policy    command.PolicyFlag
	workflows string
	workflow  string
	repo      string
}

// parseSignerDigestArgs reads the flag surface. Exactly one of --workflows
// and --workflow names the tree: a directory is a repository's whole
// workflow set, a file is the one workflow a caller is running.
func parseSignerDigestArgs(e *deriveEnv, args []string) (*signerDigestArgs, error) {
	sa := &signerDigestArgs{}

	flags := flag.NewFlagSet("stele derive "+deriveSignerDigest, flag.ContinueOnError)
	sa.policy.Register(flags,
		"; its trust.provenance.signerWorkflow names the workflow whose pin is derived (required)")
	flags.StringVar(&sa.workflows, "workflows", "",
		"a workflows directory: every .yml and .yaml file in it is read (one of --workflows, --workflow)")
	flags.StringVar(&sa.workflow, "workflow", "",
		"one workflow file — the calling workflow's own text (one of --workflows, --workflow)")
	flags.StringVar(&sa.repo, "repo", "",
		"owner/repo the policy's {owner} and {repo} expand to; required when the signer workflow is templated")

	if err := e.Parse(flags, args); err != nil {
		return nil, err
	}

	if err := sa.check(); err != nil {
		return nil, command.UsageOf(flags.Name(), err)
	}

	return sa, nil
}

// check refuses a run that does not state its inputs, or states two
// that contradict each other.
func (sa *signerDigestArgs) check() error {
	switch {
	case sa.policy.Path == "":
		return errors.New("--policy is required")
	case sa.workflows != "" && sa.workflow != "":
		return errors.New("--workflows and --workflow are exclusive — one names the tree")
	case sa.workflows == "" && sa.workflow == "":
		return errors.New("one of --workflows or --workflow is required")
	}

	return nil
}

// runDeriveSignerDigest derives the pin and prints it alone, so a
// caller reads the value with nothing to strip; what it was derived
// from goes to the log.
func runDeriveSignerDigest(sa *signerDigestArgs, doc io.Writer, out *command.Latch) error {
	target, err := signerWorkflow(&sa.policy, sa.repo)
	if err != nil {
		return err
	}

	files, subject, err := sa.tree()
	if err != nil {
		return err
	}

	pin, err := workflow.PinnedCommit(files, target, subject)
	if err != nil {
		return fmt.Errorf("derive %s: %w", deriveSignerDigest, err)
	}

	out.Logf("derive %s: %s pins %s at %s", deriveSignerDigest, subject, target, pin)

	if _, err := fmt.Fprintln(doc, pin); err != nil {
		out.Err = err
	}

	return nil
}

// signerWorkflow reads the policy's signer workflow, expanded for the
// repository when the policy states it as a role.
func signerWorkflow(policyAt *command.PolicyFlag, repo string) (string, error) {
	doc, err := policyAt.Load()
	if err != nil {
		return "", fmt.Errorf("derive %s: %w", deriveSignerDigest, err)
	}

	target, err := releaseinputs.ExpandSigner(doc.Verify(), repo)
	if err != nil {
		return "", fmt.Errorf("derive %s: %w", deriveSignerDigest, err)
	}

	return target, nil
}

// tree reads the named workflows and says what they are, for the
// refusals to open with.
func (sa *signerDigestArgs) tree() ([]workflow.File, string, error) {
	if sa.workflow != "" {
		content, err := os.ReadFile(sa.workflow)
		if err != nil {
			return nil, "", fmt.Errorf("derive %s: reading the workflow (--workflow): %w", deriveSignerDigest, err)
		}

		return []workflow.File{{Name: filepath.Base(sa.workflow), Content: content}}, sa.workflow, nil
	}

	files, err := releaseinputs.ReadWorkflowDir("--workflows", sa.workflows)
	if err != nil {
		return nil, "", fmt.Errorf("derive %s: %w", deriveSignerDigest, err)
	}

	return files, sa.workflows, nil
}
