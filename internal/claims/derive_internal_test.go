package claims

import (
	"errors"
	"fmt"
	"testing"
)

// treeFiles is a reviewed tree holding exactly these files.
type treeFiles map[string]string

//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (f treeFiles) File(path string) ([]byte, bool, error) {
	body, found := f[path]

	return []byte(body), found, nil
}

func (treeFiles) Ref() string { return "canonref" }

// unreadableTree is a reviewed tree no file can be read from.
type unreadableTree struct{ treeFiles }

//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (unreadableTree) File(string) ([]byte, bool, error) { return nil, false, errors.New("io") }

// TestAbsentControlIsFoundFalse: every way a belt-carried control can be
// absent is an answer — not found, no control, no error — whose reason
// is logged. A live one is found, and a failure finds nothing.
func TestAbsentControlIsFoundFalse(t *testing.T) {
	t.Parallel()

	const (
		gate     = "GATED"
		file     = "tasks.toml"
		live     = "claims: SIGNED_OFF live"
		ungated  = "claims: SIGNED_OFF absent: GATED is not live, so the gate carries nothing"
		notThere = "claims: SIGNED_OFF absent: tasks.toml is not in the reviewed tree"
	)

	name, requires, at := "SIGNED_OFF", gate, file
	byFile := &Property{Name: &name, RequiresProperty: &requires, File: &at}
	byTable := &Property{
		Name: &name, RequiresProperty: &requires,
		TOMLTable: &TOMLTable{File: &at, Path: []string{"tasks", "lint"}},
	}

	gated := map[string]bool{gate: true}
	declared := treeFiles{file: "[tasks.lint]\n"}
	untabled := treeFiles{file: "[tasks]\n"}

	for name, tt := range map[string]struct {
		property *Property
		claimed  map[string]bool
		tree     TreeReader
		found    bool
		said     string
		wantErr  string
	}{
		"file: the gate is not live":         {property: byFile, tree: declared, said: ungated},
		"file: it is not in the tree":        {property: byFile, claimed: gated, tree: treeFiles{}, said: notThere},
		"file: a live gate and any content":  {property: byFile, claimed: gated, tree: untabled, found: true, said: live},
		"table: the gate is not live":        {property: byTable, tree: declared, said: ungated},
		"table: its file is not in the tree": {property: byTable, claimed: gated, tree: treeFiles{}, said: notThere},
		"table: its file declares no such table": {
			property: byTable, claimed: gated, tree: untabled,
			said: "claims: SIGNED_OFF absent: tasks.toml declares no [tasks lint]",
		},
		"table: a live gate and a declared table": {
			property: byTable, claimed: gated, tree: declared, found: true, said: live,
		},
		"a tree that cannot be read": {
			property: byFile, claimed: gated, tree: unreadableTree{},
			wantErr: "claims: SIGNED_OFF: reading tasks.toml: io",
		},
		"table: its file is not TOML": {
			property: byTable, claimed: gated, tree: treeFiles{file: "="},
			wantErr: "claims: SIGNED_OFF: tasks.toml: not readable as TOML: toml: invalid character at start of key: U+003D '='",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var said string

			d := &Deriver{Tree: tt.tree, Log: func(format string, args ...any) { said += fmt.Sprintf(format, args...) }}

			ctl, found, err := d.claimGated(tt.property, tt.claimed)
			if found != tt.found || (ctl != nil) != tt.found {
				t.Errorf("claimGated = %v, %v, want found %v", ctl, found, tt.found)
			}

			if got := errText(err); got != tt.wantErr {
				t.Errorf("claimGated error = %q, want %q", got, tt.wantErr)
			}

			if said != tt.said {
				t.Errorf("logged %q, want %q", said, tt.said)
			}
		})
	}
}

// errText is what err says, and nothing where there is none.
func errText(err error) string {
	if err == nil {
		return ""
	}

	return err.Error()
}
