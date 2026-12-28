// Fuzz targets for this package's readers of bytes another party wrote
// (#510): a file of the reviewed tree, and the forge's three rules
// answers. A refusal is an answer; only a panic is a finding.

package claims

import (
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/testfile"
)

// FuzzTOMLTableExists takes the declared path as one string, a segment
// a line.
func FuzzTOMLTableExists(f *testing.F) {
	config := testfile.Read(f, "../../mise.toml")

	f.Add(config, "tasks\ntest")
	f.Add(config, "tasks\nabsent")
	f.Add(config, "settings\nlockfile\nbelow-a-value")

	f.Fuzz(func(_ *testing.T, content []byte, path string) {
		if _, err := tomlTableExists(content, strings.Split(path, "\n")); err != nil {
			return
		}
	})
}

func FuzzNewRuleSet(f *testing.F) {
	f.Add(testfile.Read(f, "testdata/forge/branches/main.json"))

	f.Fuzz(func(_ *testing.T, raw []byte) {
		rs, err := newRuleSet(ScopeBranchRules, raw)
		if err != nil {
			return
		}

		if _, err := contributingIDs(rs.elems); err != nil {
			return
		}
	})
}

func FuzzActiveTagIDs(f *testing.F) {
	f.Add(testfile.Read(f, "testdata/forge/rulesets.json"))

	f.Fuzz(func(_ *testing.T, listing []byte) {
		if _, err := activeTagIDs(listing); err != nil {
			return
		}
	})
}

func FuzzAddChangeTime(f *testing.F) {
	for _, detail := range testfile.Glob(f, "testdata/forge/rulesets/*.json") {
		f.Add(detail)
	}

	f.Fuzz(func(_ *testing.T, detail []byte) {
		if err := (&state{}).addChangeTime(detail); err != nil {
			return
		}
	})
}
