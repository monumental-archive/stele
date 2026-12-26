// The flags that two commands read one way.

package command

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/monumental-archive/stele/internal/published"
	"github.com/monumental-archive/stele/internal/release"
	"github.com/monumental-archive/stele/internal/verify"
	"github.com/monumental-archive/stele/internal/vexjoin"
)

// DigestManifest reads one sha256sum manifest from disk through the
// ONE reader for the format, shared with every other leg that takes
// one: two parsers of one format drift into a writer whose output the
// reader refuses. What says which manifest it is, and the flag that
// named it.
func DigestManifest(what, path string) ([]verify.Subject, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the operator named this file
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", what, err)
	}

	return published.ParseSubjects(string(raw))
}

// SubjectShape loads the policy and compiles the class's
// declared subject shape. A class the policy does not declare, and a
// class declared with no shape, each refuse by name: the subjects of
// a build are never assumed.
func SubjectShape(policyAt *PolicyFlag, class string) (*release.Compiled, error) {
	pol, err := policyAt.Load()
	if err != nil {
		return nil, err
	}

	ev, err := pol.Assert().EvidenceSection()
	if err != nil {
		return nil, err
	}

	c, ok := ev.Classes[class]
	if !ok {
		return nil, fmt.Errorf("class %q is not declared in %s's evidence.classes", class, policyAt.Path)
	}

	if c.Subjects == nil {
		return nil, fmt.Errorf(
			"evidence.classes.%s in %s declares no subjects — what its build leaves behind is declared, never assumed",
			class, policyAt.Path,
		)
	}

	return c.Subjects.Compile(class)
}

// InventoriesUsage is the one spelling of what the plan input IS,
// stated where both modes read it: the flag exists on `verify
// release` and `emit vsa` because they run the same engine, and two
// descriptions of one input drift.
const InventoriesUsage = "sha256sum manifest of the release's PLANNED inventory documents — " +
	"the inventory plan as digests, each owing its own release decision; " +
	"absent declares a release with no plan, judged under the whole-release decision invariant"

// SplitTypes reads a comma-separated type list, dropping the empty
// string a bare "" or a trailing comma would otherwise contribute.
func SplitTypes(s string) []string {
	var out []string

	for part := range strings.SplitSeq(s, ",") {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}

	return out
}

// LineFlag collects a repeatable string flag, in order.
type LineFlag []string

func (f *LineFlag) String() string { return strings.Join(*f, "\n") }

// Set implements flag.Value.
func (f *LineFlag) Set(v string) error {
	*f = append(*f, v)

	return nil
}

// Named reports whether a flag was given on the command line at all —
// the one way to tell an empty value from an absent one.
func Named(fs *flag.FlagSet, name string) bool {
	given := false

	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			given = true
		}
	})

	return given
}

// Decisions reads the VEX decisions of the directory --vex names.
func Decisions(dir string) (*vexjoin.Decisions, error) {
	decisions, err := vexjoin.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("vex decisions (--vex): %w", err)
	}

	return decisions, nil
}
