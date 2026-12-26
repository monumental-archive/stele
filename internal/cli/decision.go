// `emit decision`: the release decision a commit point signs
// (stele#399). Its own flag surface, like `emit manifest`: it reads
// the policy only for trust.decision and needs no trusted
// root, repository or pins — it judges proof results the
// orchestration hands it and hashes the documents they covered.

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/policy"
)

// emitDecision is the mode name.
const emitDecision = "decision"

// decisionArgs is everything `emit decision` reads.
type decisionArgs struct {
	policy       command.PolicyFlag
	in           emit.DecisionInputs
	predicateOut string
	subjectsOut  string
	p            *policy.Policy
}

// proofFlag collects `--proof name=result`, in order.
type proofFlag []emit.Proof

func (f *proofFlag) String() string { return fmt.Sprint(*f) }

// Set splits at the LAST '=': a proof's name is prose and may carry
// one, its result is a single word that never does.
func (f *proofFlag) Set(v string) error {
	name, result, ok := strings.CutLast(v, "=")
	if !ok {
		return fmt.Errorf("--proof %q is not name=result", v)
	}

	*f = append(*f, emit.Proof{Name: name, Result: result})

	return nil
}

// emitDecisionCmd runs `stele emit decision`.
func emitDecisionCmd(ctx context.Context, e *emitEnv, args []string) error {
	da, err := parseDecisionArgs(e, args)
	if err != nil {
		return err
	}

	return e.Lines(func(out *command.Latch) error { return runEmitDecision(ctx, e, da, out) })
}

// parseDecisionArgs parses the flags and loads the policy — every
// usage refusal lands here, before anything is hashed or written.
func parseDecisionArgs(e *emitEnv, args []string) (*decisionArgs, error) {
	da := &decisionArgs{}

	var (
		proofs proofFlag
		also   command.LineFlag
	)

	fs := flag.NewFlagSet("stele emit decision", flag.ContinueOnError)
	da.policy.Register(fs, " (required); its trust.decision names the predicate type and the conclusion")
	fs.StringVar(&da.in.Tag, "tag", "", "the release tag the decision opens (this, or --stream)")
	fs.BoolVar(&da.in.Stream, "stream", false, "the decision is for a stream: a publish with no tag")
	fs.StringVar(&da.in.Classes, "classes", "", "the evidence classes being published, as recorded (required)")
	fs.Var(&proofs, "proof",
		"one required proof as name=result, repeatable, in the order the record lists them; any result but "+
			"success refuses (at least one)")
	fs.StringVar(&da.in.Covered, "covered", "",
		"directory of the documents the decision covers (required); every regular file is a subject")
	fs.StringVar(&da.in.Inventory, "inventory", "",
		"the one planned inventory this decision is for: it covers that document and names nothing else")
	fs.Var(&also, "also",
		"a further subject line, `<sha256>  <name>`, covered beside the documents; repeatable")
	fs.StringVar(&da.predicateOut, "predicate-out", "", "file the decision predicate is written to (required)")
	fs.StringVar(&da.subjectsOut, "subjects-out", "", "file the sha256 subject lines are written to (required)")

	if err := e.Parse(fs, args); err != nil {
		return nil, err
	}

	da.in.Proofs, da.in.Also = proofs, also

	if err := da.load(); err != nil {
		return nil, command.UsageOf(fs.Name(), err)
	}

	return da, nil
}

// load requires the flags and reads the policy.
func (da *decisionArgs) load() error {
	switch {
	case da.policy.Path == "":
		return errors.New("--policy is required")
	case da.in.Covered == "":
		return errors.New("--covered is required")
	case da.predicateOut == "" || da.subjectsOut == "":
		return errors.New("--predicate-out and --subjects-out are both required — the signer reads the two together")
	}

	doc, err := da.policy.Load()
	if err != nil {
		return err
	}

	da.p = doc.Verify()

	return nil
}

// runEmitDecision assembles the decision and writes both files, or
// neither. Its one stdout line is `predicate-type=<uri>`, shaped for a
// workflow step's outputs, so the signer is handed the type the policy
// names rather than a second copy of it.
func runEmitDecision(ctx context.Context, e *emitEnv, da *decisionArgs, out *command.Latch) error {
	d, err := emit.Decide(da.p, &da.in, e.Clock)
	if err != nil {
		return err
	}

	// An interrupted run opens nothing.
	if err := command.Interrupted(ctx); err != nil {
		return err
	}

	if err := command.WriteDoc(
		"--subjects-out", da.subjectsOut, command.OwnerRW, command.Verbatim(d.Subjects),
	); err != nil {
		return fmt.Errorf("emit: writing the subjects: %w", err)
	}

	if err := command.WriteDoc(
		"--predicate-out", da.predicateOut, command.OwnerRW, command.Verbatim(d.Predicate),
	); err != nil {
		_ = os.Remove(da.subjectsOut) //nolint:errcheck // best-effort: the run refuses either way

		return fmt.Errorf("emit: writing the predicate: %w", err)
	}

	out.Logf("predicate-type=%s", d.PredicateType)

	return nil
}
