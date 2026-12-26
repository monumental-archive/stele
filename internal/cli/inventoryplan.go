// `derive inventory-plan`: the inventory plan a build leg states
// about what it built (stele#396). How a class's leg plans is the
// class's own declaration in the policy — its inventory kind
// and that kind's parameters — and its documents are named under its
// planned prefix there, so the producer and `assert plans` read one
// declaration. This file is the argument surface and the placement.

package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/inventoryplan"
	"github.com/monumental-archive/stele/internal/jsonx"
)

// deriveInventoryPlan is the mode name.
const deriveInventoryPlan = "inventory-plan"

// inventoryPlanArgs is the mode's whole argument surface.
type inventoryPlanArgs struct {
	class  string
	policy command.PolicyFlag
	out    string
	in     inventoryplan.PlanInputs
}

// parseInventoryPlanArgs parses and validates the flags.
func parseInventoryPlanArgs(e *deriveEnv, args []string) (*inventoryPlanArgs, error) {
	pa := &inventoryPlanArgs{}

	flags := flag.NewFlagSet("stele derive inventory-plan", flag.ContinueOnError)
	flags.StringVar(&pa.class, "class", "", "the evidence class whose build leg this is (required)")
	pa.policy.Register(flags, ": the class's inventory declaration and planned prefix (required)")
	flags.StringVar(&pa.out, "out", "", "file to write the plan to; empty prints to stdout")
	flags.StringVar(&pa.in.Dir, "dir", "", "directory holding the packaged crates (a crates leg)")
	flags.StringVar(&pa.in.Version, "version", "", "the version every packaged crate is named for (a crates leg)")
	flags.StringVar(&pa.in.CrateDir, "crate-dir", "", "the crate this cell built (a variants leg)")
	flags.StringVar(&pa.in.Variant, "variant", "", "the variant this cell built (a variants leg)")

	if err := e.Parse(flags, args); err != nil {
		return nil, err
	}

	if err := pa.check(flags.Args()); err != nil {
		return nil, command.UsageOf(flags.Name(), err)
	}

	return pa, nil
}

// check refuses a run that does not state its inputs, or was given
// arguments (rest) no flag takes.
func (pa *inventoryPlanArgs) check(rest []string) error {
	switch {
	case len(rest) > 0:
		return fmt.Errorf("unexpected argument %q", rest[0])
	case pa.class == "":
		return errors.New("--class is required")
	case pa.policy.Path == "":
		return errors.New("--policy is required")
	}

	return nil
}

// runDeriveInventoryPlan reads the class's declaration, writes the
// plan, and names every document it planned.
func runDeriveInventoryPlan(pa *inventoryPlanArgs, doc io.Writer, out *command.Latch) error {
	pol, err := pa.policy.Load()
	if err != nil {
		return fmt.Errorf("derive inventory-plan: %w", err)
	}

	ev, err := pol.Assert().EvidenceSection()
	if err != nil {
		return fmt.Errorf("derive inventory-plan: %w", err)
	}

	cp, ok := ev.Classes[pa.class]
	if !ok {
		return fmt.Errorf("derive inventory-plan: class %q is not declared in the policy", pa.class)
	}

	entries, err := inventoryplan.InventoryPlan(pa.class, &cp, &pa.in)
	if err != nil {
		return fmt.Errorf("derive inventory-plan: %w", err)
	}

	encode := func(w io.Writer) error { return jsonx.EncodeIndent(w, entries) }

	if pa.out == "" {
		if out.Err == nil {
			out.Err = encode(doc)
		}
	} else if err := command.WriteDoc("--out", pa.out, command.OwnerRW, encode); err != nil {
		return fmt.Errorf("derive inventory-plan: %w", err)
	}

	for _, e := range entries {
		out.Logf("plans inventory %s for package %s", e.Doc, e.Params.CargoPackage)
	}

	return nil
}
