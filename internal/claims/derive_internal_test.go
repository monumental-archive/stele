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
	p := &Property{Name: &name, RequiresProperty: &requires, File: &at, TablePath: []string{"tasks", "lint"}}

	live := map[string]bool{gate: true}
	declared := treeFiles{file: "[tasks.lint]\n"}

	for _, tt := range []struct {
		name    string
		claimed map[string]bool
		tree    treeFiles
		found   bool
	}{
		{name: "the gate is not live", claimed: nil, tree: declared, found: false},
		{name: "the file is not in the tree", claimed: live, tree: nil, found: false},
		{name: "the file declares no such table", claimed: live, tree: treeFiles{file: "[tasks]\n"}, found: false},
		{name: "a live gate and a declared table", claimed: live, tree: declared, found: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctl, found, err := (&Deriver{Tree: tt.tree}).claimGated(p, tt.claimed)
			if err != nil || found != tt.found || (ctl != nil) != tt.found {
				t.Fatalf("claimGated = %v, %v, %v, want found %v", ctl, found, err, tt.found)
			}
		})
	}
}
