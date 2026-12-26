// `derive vex-subjects`: which published releases one VEX decision
// reaches, and the subjects a claim about it is signed over. The
// walk, the trust rule and the join are the assert engine's own
// (internal/sbomwalk, internal/triage) — this file is the argument
// surface and the wiring, nothing else.

package derivecmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/population"
	"github.com/monumental-archive/stele/internal/triage"
	"github.com/monumental-archive/stele/internal/vexjoin"
	"github.com/monumental-archive/stele/internal/vexsubjects"
)

const deriveVEXSubjects = "vex-subjects"

// vexSubjectsArgs is the mode's whole argument surface. The org's
// conventions — what an inventory asset is called, what pins a
// release's bytes, which ecosystems are base layers — are read from
// the policy that already declares them, never restated as
// flags: a second spelling of an org fact is a second source of it.
type vexSubjectsArgs struct {
	policy       command.PolicyFlag
	decisions    pathList
	org          string
	repo         string
	snapshotDir  string
	out          string
	unsignedOnly bool
	store        string
}

// pathList collects a repeatable path flag, in order.
type pathList []string

func (p *pathList) String() string { return strings.Join(*p, " ") }

func (p *pathList) Set(v string) error {
	*p = append(*p, v)

	return nil
}

// parseVEXSubjectsArgs parses and validates the flags.
func parseVEXSubjectsArgs(e *deriveEnv, args []string) (*vexSubjectsArgs, error) {
	va := &vexSubjectsArgs{}

	flags := flag.NewFlagSet("stele derive vex-subjects", flag.ContinueOnError)
	va.policy.Register(flags, " (required)")
	flags.Var(&va.decisions, "decision",
		"path to a *.openvex.json decision whose affected releases are derived; repeatable, at least one — "+
			"each is planned on its own, and one refused never hides the rest")
	flags.StringVar(&va.org, "org", "", "organisation whose releases are walked (this or --repo)")
	flags.StringVar(&va.repo, "repo", "",
		"owner/name whose releases are walked — the single-repository population (this or --org)")
	flags.StringVar(&va.snapshotDir, "snapshot", "", "replay a captured snapshot directory instead of the live API")
	flags.StringVar(&va.out, "out", "", "file to write the document to; empty prints to stdout")
	flags.BoolVar(&va.unsignedOnly, "unsigned-only", false,
		"omit every decision the attestation store already holds; a store that cannot be read is exit 4 "+
			"for that decision, never read as signed or unsigned (needs --store)")
	flags.StringVar(&va.store, "store", "",
		"owner/name whose attestation store holds the signed decisions — the repository the signer "+
			"persists them in (with --unsigned-only)")

	if err := e.Parse(flags, args); err != nil {
		return nil, err
	}

	if err := va.check(); err != nil {
		return nil, command.UsageOf(flags.Name(), err)
	}

	return va, nil
}

// check refuses a run that does not state its inputs, or states two
// that contradict each other.
func (va *vexSubjectsArgs) check() error {
	switch {
	case va.policy.Path == "":
		return errors.New("--policy is required")
	case len(va.decisions) == 0:
		return errors.New("--decision is required")
	case va.unsignedOnly && !strings.Contains(va.store, "/"):
		return errors.New("--unsigned-only needs --store owner/name: the store it asks is named, never assumed")
	case !va.unsignedOnly && va.store != "":
		return errors.New("--store is read only with --unsigned-only")
	case va.org == "" && va.repo == "":
		return errors.New("--org or --repo is required")
	case va.org != "" && va.repo != "":
		return errors.New("--org and --repo are exclusive: one population, named once")
	case va.repo != "" && !strings.Contains(va.repo, "/"):
		return errors.New("--repo must be owner/name")
	}

	seen := map[string]bool{}
	for _, d := range va.decisions {
		if seen[d] {
			return fmt.Errorf("--decision %s is named twice — one decision is planned once", d)
		}

		seen[d] = true
	}

	return nil
}

// runDeriveVEXSubjects plans every decision, writes the plan whole
// whatever it holds, and returns what it found: blind when any decision
// went unjudged because the store could not be read, refused when any
// decision was refused.
func runDeriveVEXSubjects(
	ctx context.Context, e *deriveEnv, va *vexSubjectsArgs, doc io.Writer, out *command.Latch,
) error {
	plan, err := planVEXSubjects(ctx, e, va, out)
	if errors.Is(err, vexsubjects.ErrStoreUnreadable) {
		return command.AsBlind(err)
	}

	if err != nil {
		return err
	}

	if err := command.WriteJSONDoc(va.out, plan, doc, out); err != nil {
		return err
	}

	// The plan names each decision it refused and why, so nothing is
	// written beside it.
	switch {
	case plan.Blind():
		return command.AsBlind(command.ErrReported)
	case len(plan.Refused) > 0:
		return command.AsRefused(command.ErrReported)
	}

	return nil
}

// planVEXSubjects plans every decision.
func planVEXSubjects(
	ctx context.Context, e *deriveEnv, va *vexSubjectsArgs, out *command.Latch,
) (*vexsubjects.Plan, error) {
	pol, err := va.policy.Load()
	if err != nil {
		return nil, fmt.Errorf("derive vex-subjects: %w", err)
	}

	if pol.BlastRadius == nil {
		return nil, fmt.Errorf("derive vex-subjects: %s declares no blastRadius section — the base-layer"+
			" classification this join reads has no source", va.policy.Path)
	}

	ev, err := pol.Assert().EvidenceSection()
	if err != nil {
		return nil, fmt.Errorf("derive vex-subjects: %w", err)
	}

	forge := e.NewForge()
	if va.snapshotDir != "" {
		s, serr := command.OpenSnapshot(va.snapshotDir)
		if serr != nil {
			return nil, fmt.Errorf("derive vex-subjects: %w", serr)
		}
		//mutants:equivalent statement_removal 3 defer\scommand.CloseSession(s,\se.Stderr) <removed> exit closes it too
		defer command.CloseSession(s, e.Stderr)

		forge = s
	}

	pop, err := population.Resolve(ctx, population.Scope{Org: va.org, Repo: va.repo}, forge, pol.Population)
	if err != nil {
		return nil, fmt.Errorf("derive vex-subjects: %w", err)
	}

	// The same track the blast-radius walk covers, and for the same
	// reason: this mode derives which releases an advisory reaches
	// from their SBOMs, so a repository declared outside the
	// dependency track has nothing here to be affected.
	repos, err := assert.BlastRadiusSubjects.Enumerate(pop)
	if err != nil {
		return nil, fmt.Errorf("derive vex-subjects: %w", err)
	}

	d := &vexsubjects.Deriver{
		Org:        pop.Owner(),
		SBOMSuffix: *ev.SBOMSuffix,
		Checksums:  *ev.Checksums,
		Triage:     &triage.Policy{BaseEcosystems: pol.BlastRadius.OSEcosystems},
		Judged:     pol.Assert().ReleaseTags().Published("derive: vex-subjects", out.Logf),
		Forge:      forge,
		Scanner:    e.NewScanner(),
		Log:        out.Logf,
	}

	pl := &vexsubjects.Planner{
		Derive: func(decisions *vexjoin.Decisions, origin string) (*vexsubjects.Document, error) {
			return d.Affected(ctx, repos, decisions, origin)
		},
		UnsignedOnly: va.unsignedOnly,
		Log:          out.Logf,
	}

	if va.unsignedOnly {
		store, ok := forge.(vexsubjects.Store)
		if !ok {
			return nil, errors.New("derive vex-subjects: --unsigned-only asks the live attestation store, and" +
				" this forge cannot read one")
		}

		pl.Store = store
		pl.StoreOwner, pl.StoreRepo, _ = strings.Cut(va.store, "/")
	}

	plan, err := pl.Plan(ctx, readDecisionFiles(va.decisions))
	if err != nil {
		return nil, fmt.Errorf("derive vex-subjects: %w", err)
	}

	// The planner files a read that failed as that decision's refusal,
	// so an interrupted run's plan is no answer about any of them.
	if cut := command.Interrupted(ctx); cut != nil {
		return nil, cut
	}

	out.Logf("derive: vex-subjects: %d decision(s) to sign, %d already held, %d refused",
		len(plan.Cells), len(plan.Held), len(plan.Refused))

	return plan, nil
}

// readDecisionFiles reads every named decision, in order. A file that
// cannot be read is carried as its error: the planner refuses it by
// name and plans the rest.
func readDecisionFiles(paths []string) []vexsubjects.DecisionFile {
	files := make([]vexsubjects.DecisionFile, 0, len(paths))

	for _, path := range paths {
		raw, err := os.ReadFile(path) //nolint:gosec // G304: the operator named this file
		if err != nil {
			err = fmt.Errorf("reading the decision (--decision): %w", err)
		}

		files = append(files, vexsubjects.DecisionFile{Path: path, Raw: raw, Err: err})
	}

	return files
}
