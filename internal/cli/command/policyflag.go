// The --policy flag: the one policy document a mode reads, declared and
// read one way by every mode that takes it (stele#494).

package command

import (
	"flag"
	"fmt"
	"os"

	"github.com/monumental-archive/stele/internal/policyfile"
)

// PolicyFlag is where the policy document is.
type PolicyFlag struct {
	Path string
}

// Register declares --policy. About says what the mode reads the
// document for, and whether the flag is required.
func (p *PolicyFlag) Register(fs *flag.FlagSet, about string) {
	fs.StringVar(&p.Path, "policy", "", "path to the committed policy document"+about)
}

// Read is the document's bytes, for a mode that needs them beside the
// decoded document.
func (p *PolicyFlag) Read() ([]byte, error) {
	b, err := os.ReadFile(p.Path)
	if err != nil {
		return nil, fmt.Errorf("reading the policy (--policy): %w", err)
	}

	return b, nil
}

// Load reads the document through the one loader. It names NO verb: a
// loader that stamped one on every caller told a `stele level` board
// consumer that `derive vex-subjects` had failed (stele#260), so each
// command adds its own. What it adds is the path, which the loader
// never sees.
func (p *PolicyFlag) Load() (*policyfile.Document, error) {
	b, err := p.Read()
	if err != nil {
		return nil, err
	}

	d, err := policyfile.Load(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.Path, err)
	}

	return d, nil
}
