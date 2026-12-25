// `derive subjects`: the digests a build's provenance names, computed
// against the legs its matrix planned (stele#393). What one planned
// leg leaves behind is the class's subject shape, declared on its
// evidence.classes entry (stele#442) and judged by internal/release; this
// file is the argument surface and the placement, nothing else.
//
// The planned legs arrive as DATA, the build workflow's own `expected`
// list, never as a name pattern: which names a leg produces is the
// class's declared shape, and a pattern on the command line would be a
// second one. The lines are printed and, when asked, written to
// files; writing them to GITHUB_OUTPUT stays the workflow's one line.

package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/release"
)

// deriveSubjects is the mode name.
const deriveSubjects = "subjects"

// subjectsArgs is the mode's whole argument surface.
type subjectsArgs struct {
	policy         policyFlag
	class          string
	expected       string
	dir            string
	subjectsOut    string
	legSubjectsOut string
	registryOut    string
	assetClass     *release.AssetClass
	registryClass  *release.RegistryClass
}

// parseSubjectsArgs parses and validates the flags.
func parseSubjectsArgs(e *env, args []string) (*subjectsArgs, error) {
	sa := &subjectsArgs{}

	flags := flag.NewFlagSet("stele derive subjects", flag.ContinueOnError)
	sa.policy.register(flags, ", declaring the class's subject shape (required)")
	flags.StringVar(&sa.class, "class", "", "the evidence class whose build this is (required)")
	flags.StringVar(&sa.expected, "expected", "",
		"path to the planned legs, the build matrix's JSON list of strings; /dev/stdin reads a pipe (required)")
	flags.StringVar(&sa.dir, "dir", "",
		"directory holding the built assets, or the digest documents for a registry class (required)")
	flags.StringVar(&sa.subjectsOut, "subjects-out", "", "file to write the subject lines to as well")
	flags.StringVar(&sa.legSubjectsOut, "leg-subjects-out", "", "file to write the leg-grouped subject lines to")
	flags.StringVar(&sa.registryOut, "registry-subjects-out", "",
		"file to write a registry class's subject lines to as well")

	if err := e.parse(flags, args); err != nil {
		return nil, err
	}

	if err := sa.check(flags.Args()); err != nil {
		return nil, usageOf(flags.Name(), err)
	}

	if err := sa.readShape(); err != nil {
		return nil, usageOf(flags.Name(), err)
	}

	return sa, nil
}

// check refuses a run that does not state its inputs, or was given
// arguments (rest) no flag takes.
func (sa *subjectsArgs) check(rest []string) error {
	switch {
	case len(rest) > 0:
		return fmt.Errorf("unexpected argument %q", rest[0])
	case sa.policy.path == "":
		return errors.New("--policy is required")
	case sa.class == "":
		return errors.New("--class is required")
	case sa.expected == "":
		return errors.New("--expected is required")
	case sa.dir == "":
		return errors.New("--dir is required")
	}

	return nil
}

// readShape reads the class's declared shape from the policy, and
// refuses an output flag that belongs to the other shape.
func (sa *subjectsArgs) readShape() error {
	shape, err := subjectShape(&sa.policy, sa.class)
	if err != nil {
		return err
	}

	sa.assetClass, sa.registryClass = shape.Files, shape.Registry

	if sa.assetClass != nil && sa.registryOut != "" {
		return fmt.Errorf("--registry-subjects-out: %s ships files, not registry subjects", sa.class)
	}

	if sa.assetClass == nil && (sa.subjectsOut != "" || sa.legSubjectsOut != "") {
		return fmt.Errorf("--subjects-out and --leg-subjects-out: %s publishes to a registry; its lines are"+
			" --registry-subjects-out", sa.class)
	}

	return nil
}

// subjectShape loads the policy and compiles the class's
// declared subject shape. A class the policy does not declare, and a
// class declared with no shape, each refuse by name: the subjects of
// a build are never assumed.
func subjectShape(policyAt *policyFlag, class string) (*release.Compiled, error) {
	pol, err := policyAt.load()
	if err != nil {
		return nil, err
	}

	ev, err := pol.Assert().EvidenceSection()
	if err != nil {
		return nil, err
	}

	c, ok := ev.Classes[class]
	if !ok {
		return nil, fmt.Errorf("class %q is not declared in %s's evidence.classes", class, policyAt.path)
	}

	if c.Subjects == nil {
		return nil, fmt.Errorf(
			"evidence.classes.%s in %s declares no subjects — what its build leaves behind is declared, never assumed",
			class, policyAt.path,
		)
	}

	return c.Subjects.Compile(class)
}

// subjectsOutput is one set of lines and the file a flag named for it.
type subjectsOutput struct {
	flag, path string
	lines      []byte
}

// runDeriveSubjects computes the lines, then places them. Nothing is
// written until the whole set has been judged, so a refused set
// leaves no file a later step could mistake for a manifest.
func runDeriveSubjects(sa *subjectsArgs, out *latch) error {
	planned, err := readPlannedLegs(sa.expected)
	if err != nil {
		return err
	}

	var (
		primary []byte
		outputs []subjectsOutput
	)

	if sa.registryClass != nil {
		r, rerr := sa.registryClass.RegistrySubjects(sa.dir, planned)
		if rerr != nil {
			return fmt.Errorf("derive subjects: %w", rerr)
		}

		primary = r.Bytes()
		outputs = []subjectsOutput{{"--registry-subjects-out", sa.registryOut, primary}}
	} else {
		m, merr := sa.assetClass.Subjects(sa.dir, planned)
		if merr != nil {
			return fmt.Errorf("derive subjects: %w", merr)
		}

		primary = m.SubjectLines()
		outputs = []subjectsOutput{
			{"--subjects-out", sa.subjectsOut, primary},
			{"--leg-subjects-out", sa.legSubjectsOut, m.LegLines()},
		}
	}

	for _, o := range outputs {
		if o.path == "" {
			continue
		}

		if err := writeDoc(o.flag, o.path, ownerRW, verbatim(o.lines)); err != nil {
			return fmt.Errorf("derive subjects: writing the lines: %w", err)
		}
	}

	// The lines the shell printed, so a run's log shows what was
	// computed.
	if out.err == nil {
		_, out.err = out.w.Write(primary)
	}

	return nil
}

// readPlannedLegs reads the matrix's planned list: a JSON array of
// strings, each present. A null in it is refused rather than read as
// an empty leg.
func readPlannedLegs(path string) ([]string, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the operator named this file
	if err != nil {
		return nil, fmt.Errorf("derive subjects: reading the planned legs (--expected): %w", err)
	}

	list, err := jsonx.DecodeBytes[[]*string](raw)
	if err != nil {
		return nil, fmt.Errorf("derive subjects: the planned legs in %s are not a JSON list of strings: %w", path, err)
	}

	planned := make([]string, 0, len(*list))

	for i, entry := range *list {
		if entry == nil {
			return nil, fmt.Errorf("derive subjects: planned leg %d in %s is null", i, path)
		}

		planned = append(planned, *entry)
	}

	return planned, nil
}
