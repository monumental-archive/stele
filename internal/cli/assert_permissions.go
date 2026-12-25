// The permissions target's inputs: two trees and no more. The
// reusable tree is read once from the checkout `--tree` names; the
// callers come either from the checkout `--callers` names — the
// policy's declared caller directories under it — or from every
// repository in the population, walked through the forge.
//
// Both caller shapes exist because the same question is asked at two
// moments. At a pin bump, the callers are the bumping repository's
// own stubs and the tree is the canon it just pinned: the answer is
// actionable in the pull request that changed it. On a schedule, the
// callers are every consumer in the population and the tree is the
// shared repository's current state: the answer is a forecast of the
// next bump. One engine, one policy, two populations.

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/population"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/workflow"
)

// permissionsArgs is everything the target reads.
type permissionsArgs struct {
	policy     policyFlag
	debtPath   string
	treeDir    string
	callersDir string
	scope      population.Scope
	recording  recordFlags
	jsonOut    bool
}

// parsePermissionsArgs parses the target's flags.
func parsePermissionsArgs(e *env, args []string) (*permissionsArgs, error) {
	in := &permissionsArgs{}

	flags := flag.NewFlagSet(assertName(targetPermissions), flag.ContinueOnError)
	in.policy.register(flags, " (required)")
	debtFlag(flags, &in.debtPath)
	flags.StringVar(&in.treeDir, "tree", ".",
		"checkout root holding the policy's declared reusable workflow tree")
	flags.StringVar(&in.callersDir, "callers", "",
		`checkout root whose declared caller directories are judged (default ".", exclusive with --org/--repo)`)
	flags.StringVar(&in.scope.Org, "org", "",
		"organisation whose repositories are judged as callers, through the forge (this or --repo)")
	flags.StringVar(&in.scope.Repo, "repo", "",
		"owner/name judged as a caller — the single-repository population (this or --org)")
	in.recording.register(flags)
	flags.BoolVar(&in.jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := e.parse(flags, args); err != nil {
		return nil, err
	}

	if err := in.check(flags.NArg()); err != nil {
		return nil, usageOf(flags.Name(), err)
	}

	if !in.walked() && in.callersDir == "" {
		in.callersDir = "."
	}

	return in, nil
}

// walked reports whether the callers are a population read through the
// forge rather than one checkout.
func (in *permissionsArgs) walked() bool { return in.scope != population.Scope{} }

// check holds the flags together before anything is read.
func (in *permissionsArgs) check(extra int) error {
	if in.policy.path == "" {
		return errors.New("--policy is required")
	}

	if in.walked() {
		if err := checkScope(in.scope); err != nil {
			return err
		}
	}

	if in.callersDir != "" && in.walked() {
		return errors.New("--callers reads a checkout and --org/--repo walk the forge: name one caller population")
	}

	if err := in.recording.check(); err != nil {
		return err
	}

	switch {
	case in.recording != recordFlags{} && !in.walked():
		return errors.New("--snapshot and --capture record a forge walk: name --org or --repo")
	case extra > 0:
		// Silently ignoring named files would report a green check over
		// a population the caller did not get.
		return errors.New("the callers come from --callers, --org or --repo; extra arguments name nothing")
	}

	return nil
}

// assertPermissions runs the caller/callee permissions join.
func assertPermissions(ctx context.Context, e *env, args []string) error {
	in, err := parsePermissionsArgs(e, args)
	if err != nil {
		return err
	}

	name := assertName(targetPermissions)

	pol, err := loadPermissionsPolicy(&in.policy)
	if err != nil {
		return usageOf(name, err)
	}

	tree, err := reusableTree(pol.Permissions, in.treeDir)
	if err != nil {
		return usageOf(name, err)
	}

	j, err := openJournal(debtPathFor(pol, in.debtPath), targetPermissions)
	if err != nil {
		return err
	}

	run := newAssertRun(e, targetPermissions, in.subject(), in.jsonOut)
	defer run.close()

	// The population of a run that could not gather its inputs.
	unread := report.PopulationFromEvidence(0, "walk incomplete")

	// The forge is built only for a walk: a checkout-local run reads
	// nothing over the network, so it needs no credential and no
	// client.
	if in.walked() {
		if err = run.readThrough(&in.recording); err != nil {
			return e.emitReport(ctx, refusal(targetPermissions, run.subject, err.Error(), unread), in.jsonOut)
		}
	}

	callers, err := in.callers(ctx, pol, run.forge)
	if err != nil {
		// The report's own finding is the only place this is said.
		return e.emitReport(ctx, refusal(targetPermissions, run.subject, err.Error(), unread), in.jsonOut)
	}

	rep, err := assert.Permissions(pol, run.subject, tree, callers, j, run.out.logf)

	return run.finish(ctx, rep, err, unread)
}

// loadPermissionsPolicy loads the policy and refuses one that
// declares no permissions section — the section's PRESENCE is the
// declared obligation, so its absence is a run that was asked for
// nothing, never a run that found nothing.
func loadPermissionsPolicy(policyAt *policyFlag) (*assert.Policy, error) {
	doc, err := policyAt.load()
	if err != nil {
		return nil, err
	}

	pol := doc.Assert()

	if pol.Permissions == nil {
		return nil, errors.New("the policy declares no permissions section")
	}

	return pol, nil
}

// reusableTree reads the declared shared-workflow tree out of the
// checkout. A policy that declares no reusable tree reads none: an
// adopter whose reusable workflows all live beside their callers has
// a join covering local calls alone, and handing it a tree would be
// this tool inventing a convention.
func reusableTree(pp *assert.PermissionsPolicy, root string) ([]workflow.File, error) {
	if pp.Reusable == nil {
		return nil, nil
	}

	files, found, err := checkoutWorkflows(root, *pp.Reusable.Dir)
	if err != nil {
		return nil, fmt.Errorf("the reusable tree (--tree): %w", err)
	}

	if !found {
		// Absence here is blindness, not an answer: every call into the
		// declared tree would read as a missing callee, which is a wave
		// of findings that says "the tree is not here" in the least
		// legible way available.
		return nil, fmt.Errorf(
			"the policy declares the reusable tree %s of %s and %s holds no such directory"+
				" — pass --tree <path> to supply it from elsewhere",
			*pp.Reusable.Dir, *pp.Reusable.Repo, root,
		)
	}

	return files, nil
}

// checkoutWorkflows reads one directory's workflow files out of the
// checkout at root. A checkout that is not there holds no directory.
func checkoutWorkflows(root, dir string) ([]workflow.File, bool, error) {
	checkout, err := os.OpenRoot(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}

	if err != nil {
		return nil, false, fmt.Errorf("opening the checkout: %w", err)
	}

	files, found, err := workflowDir(checkout, dir)

	return files, found, errors.Join(err, checkout.Close())
}

// subject is what the run judges: the population, or the checkout.
func (in *permissionsArgs) subject() string {
	if in.walked() {
		return in.scope.Subject()
	}

	return in.callersDir
}

// callers builds the caller sets. A checkout-local run reads no forge
// and has no population either, because a checkout is not an
// organisation and the declaration says nothing about the directories
// in front of it.
func (in *permissionsArgs) callers(
	ctx context.Context, pol *assert.Policy, forge gh.Forge,
) ([]assert.CallerSet, error) {
	if !in.walked() {
		return localCallers(pol.Permissions, in.callersDir)
	}

	pop, err := resolvePopulation(ctx, in.scope, forge, pol.Population)
	if err != nil {
		return nil, err
	}

	repos, err := assert.PermissionsSubjects.Enumerate(pop)
	if err != nil {
		return nil, err
	}

	return forgeCallers(ctx, pop.Owner(), repos, forge)
}

// localCallers reads each declared caller directory out of one
// checkout. A declared directory the checkout does not carry is an
// ANSWER, not a defect: an org declares the directories its trees may
// use, and a consumer that keeps one of them is conforming. What such
// a run judged is carried by the population count, which is files,
// never directories.
func localCallers(pp *assert.PermissionsPolicy, root string) ([]assert.CallerSet, error) {
	checkout, err := os.OpenRoot(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, fmt.Errorf("the callers (--callers): %w", err)
	}

	sets, err := callersIn(checkout, pp.CallerDirs)
	if err = errors.Join(err, checkout.Close()); err != nil {
		return nil, fmt.Errorf("the callers (--callers): %w", err)
	}

	return sets, nil
}

// callersIn is localCallers inside the checkout, opened.
func callersIn(checkout *os.Root, dirs []string) ([]assert.CallerSet, error) {
	sets := make([]assert.CallerSet, 0, len(dirs))

	for _, dir := range dirs {
		files, found, err := workflowDir(checkout, dir)
		if err != nil {
			return nil, err
		}

		if !found {
			continue
		}

		sets = append(sets, assert.CallerSet{Origin: dir, Dir: dir, Files: files})
	}

	return sets, nil
}

// forgeCallers reads every population member's workflows. One set per
// repository, because a local call names a workflow in its OWN
// repository — merging the population into one set would let one
// repository's workflow answer another's call.
func forgeCallers(ctx context.Context, owner string, repos []string, forge gh.Forge) ([]assert.CallerSet, error) {
	sets := make([]assert.CallerSet, 0, len(repos))

	for _, repo := range repos {
		files, err := forge.Workflows(ctx, owner, repo)
		if err != nil {
			return nil, err
		}

		sets = append(sets, assert.CallerSet{
			Origin: owner + "/" + repo, Dir: gh.WorkflowDir, Files: files,
		})
	}

	return sets, nil
}

// workflowDir reads one directory's workflow files, in name order.
// found=false is the directory's absence, which callers judge for
// themselves: absent is an answer for a caller directory and
// blindness for the reusable tree.
func workflowDir(checkout *os.Root, dir string) ([]workflow.File, bool, error) {
	named, err := checkout.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}

	if err != nil {
		return nil, false, fmt.Errorf("reading %s: %w", filepath.Join(checkout.Name(), dir), err)
	}

	files, err := workflowsIn(named)

	return files, true, errors.Join(err, named.Close())
}

// workflowsIn reads the workflow files of a directory, opened.
func workflowsIn(dir *os.Root) ([]workflow.File, error) {
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", dir.Name(), err)
	}

	var files []workflow.File

	for _, e := range entries {
		if e.IsDir() || !isWorkflowName(e.Name()) {
			continue
		}

		content, rerr := dir.ReadFile(e.Name())
		if rerr != nil {
			return nil, fmt.Errorf("reading %s: %w", filepath.Join(dir.Name(), e.Name()), rerr)
		}

		files = append(files, workflow.File{Name: e.Name(), Content: content})
	}

	return files, nil
}

// isWorkflowName reports whether a directory entry is a workflow
// file. The two extensions are the platform's, not an org's — it
// reads workflows from these and ignores everything else in the
// directory, which is why the org's own properties.json files beside
// its templates are not workflows this walk must refuse.
func isWorkflowName(name string) bool {
	ext := filepath.Ext(name)

	return ext == ".yml" || ext == ".yaml"
}
