package claims

import (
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

// TestAbsentControlIsFoundFalse: every way a belt-carried control can be
// absent is an answer — not found, no control, no error — and a live one
// is found.
func TestAbsentControlIsFoundFalse(t *testing.T) {
	t.Parallel()

	const (
		gate = "GATED"
		file = "tasks.toml"
	)

	name, requires, at := "SIGNED_OFF", gate, file
	byFile := &Property{Name: &name, RequiresProperty: &requires, File: &at}
	byTable := &Property{
		Name: &name, RequiresProperty: &requires,
		TOMLTable: &TOMLTable{File: &at, Path: []string{"tasks", "lint"}},
	}

	live := map[string]bool{gate: true}
	declared := treeFiles{file: "[tasks.lint]\n"}
	untabled := treeFiles{file: "[tasks]\n"}

	for _, tt := range []struct {
		name     string
		property *Property
		claimed  map[string]bool
		tree     treeFiles
		found    bool
	}{
		{name: "file: the gate is not live", property: byFile, claimed: nil, tree: declared, found: false},
		{name: "file: it is not in the tree", property: byFile, claimed: live, tree: nil, found: false},
		{name: "file: a live gate and any content", property: byFile, claimed: live, tree: untabled, found: true},
		{name: "table: the gate is not live", property: byTable, claimed: nil, tree: declared, found: false},
		{name: "table: its file is not in the tree", property: byTable, claimed: live, tree: nil, found: false},
		{name: "table: its file declares no such table", property: byTable, claimed: live, tree: untabled, found: false},
		{name: "table: a live gate and a declared table", property: byTable, claimed: live, tree: declared, found: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctl, found, err := (&Deriver{Tree: tt.tree}).claimGated(tt.property, tt.claimed)
			if err != nil || found != tt.found || (ctl != nil) != tt.found {
				t.Fatalf("claimGated = %v, %v, %v, want found %v", ctl, found, err, tt.found)
			}
		})
	}
}
