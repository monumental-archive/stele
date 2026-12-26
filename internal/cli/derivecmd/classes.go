// `derive classes`: the evidence classes a release request declares
// (stele#403). The vocabulary is the policy's evidence.classes;
// this file is the argument surface and the printing, nothing else.
// What the event is — a tag, a version — stays the workflow's.

package derivecmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// deriveClasses is the mode name.
const deriveClasses = "classes"

// classesArgs is the mode's whole argument surface.
type classesArgs struct {
	policy  command.PolicyFlag
	classes string
	given   givenFlag
}

// givenFlag collects `--given name=value`, one value per name.
type givenFlag map[string]string

func (g givenFlag) String() string { return fmt.Sprint(map[string]string(g)) }

// Set splits at the first '=': an input's name never carries one, its
// value (a crate, a path) may.
func (g givenFlag) Set(v string) error {
	name, value, ok := strings.Cut(v, "=")

	if !ok || name == "" {
		return fmt.Errorf("--given %q is not name=value", v)
	}

	if _, dup := g[name]; dup {
		return fmt.Errorf("--given %s is named twice — one input has one value", name)
	}

	g[name] = value

	return nil
}

// deriveClassesCmd runs `stele derive classes`.
func deriveClassesCmd(_ context.Context, e *deriveEnv, args []string) error {
	ca, err := parseClassesArgs(e, args)
	if err != nil {
		return err
	}

	return e.Document("", func(doc io.Writer, log *command.Latch) error { return runDeriveClasses(ca, doc, log) })
}

// parseClassesArgs parses and validates the flags.
func parseClassesArgs(e *deriveEnv, args []string) (*classesArgs, error) {
	ca := &classesArgs{given: givenFlag{}}

	flags := flag.NewFlagSet("stele derive classes", flag.ContinueOnError)
	ca.policy.Register(flags, ", whose evidence.classes is the vocabulary (required)")
	flags.StringVar(&ca.classes, "classes", "", "the requested classes, comma-separated (required)")
	flags.Var(ca.given, "given",
		"a request input an expansion turns on, as name=value; repeatable, and an empty value is not given")

	if err := e.Parse(flags, args); err != nil {
		return nil, err
	}

	if ca.policy.Path == "" {
		return nil, command.UsageOf(flags.Name(), errors.New("--policy is required"))
	}

	return ca, nil
}

// runDeriveClasses validates the request and prints the declaration
// as `key=value` lines, the shape a workflow step's outputs take:
// classes first, then every declared output key in policy order,
// always — an output whose expansion did not fire is printed empty.
func runDeriveClasses(ca *classesArgs, doc io.Writer, out *command.Latch) error {
	pol, err := ca.policy.Load()
	if err != nil {
		return fmt.Errorf("derive classes: %w", err)
	}

	requested, err := assert.ParseClassRequest(ca.classes)
	if err != nil {
		return fmt.Errorf("derive classes: %w", err)
	}

	d, err := pol.Assert().DeclareClasses(requested, ca.given)
	if err != nil {
		return fmt.Errorf("derive classes: %w", err)
	}

	out.Logf("derive: classes: the evidence declares %s", strings.Join(d.Classes, ","))

	lines := []string{"classes=" + strings.Join(d.Classes, ",")}
	for _, o := range d.Outputs {
		lines = append(lines, o.Key+"="+o.Value)
	}

	if _, err := fmt.Fprintln(doc, strings.Join(lines, "\n")); err != nil {
		out.Err = err
	}

	return nil
}
