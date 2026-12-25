// The --policy flag: the one policy document a mode reads, declared and
// read one way by every mode that takes it (stele#494).

package cli

import (
	"flag"
	"fmt"
	"os"

	"github.com/monumental-archive/stele/internal/policyfile"
)

// policyFlag is where the policy document is.
type policyFlag struct {
	path string
}

// register declares --policy. About says what the mode reads the
// document for, and whether the flag is required.
func (p *policyFlag) register(fs *flag.FlagSet, about string) {
	fs.StringVar(&p.path, "policy", "", "path to the committed policy document"+about)
}

// read is the document's bytes, for a mode that needs them beside the
// decoded document.
func (p *policyFlag) read() ([]byte, error) {
	b, err := os.ReadFile(p.path)
	if err != nil {
		return nil, fmt.Errorf("reading the policy (--policy): %w", err)
	}

	return b, nil
}

// load reads the document through the one loader. It names NO verb: a
// loader that stamped one on every caller told a `stele level` board
// consumer that `derive vex-subjects` had failed (stele#260), so each
// command adds its own. What it adds is the path, which the loader
// never sees.
func (p *policyFlag) load() (*policyfile.Document, error) {
	b, err := p.read()
	if err != nil {
		return nil, err
	}

	d, err := policyfile.Load(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.path, err)
	}

	return d, nil
}
