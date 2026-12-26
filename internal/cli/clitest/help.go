package clitest

import (
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Help holds what a command says of itself to the goldens in dir: its
// synopsis, the flags of each mode under it in the golden of the mode's
// name, and in flags.golden its own, where it takes any. The defaults in
// them are conventions that a caller who passes none relies on. A text
// changed on purpose is changed in its golden too.
func Help(tb testing.TB, cmd Command, dir string) {
	tb.Helper()

	// The flag package indents with a tab, which no text file of this
	// tree holds.
	asked := func(words ...string) string {
		ran := RanIn(tb.Context(), NewEnv(tb), cmd, append(words, "-h"))

		return strings.ReplaceAll(ran.Stdout, "\t", "    ")
	}

	node := cmd(NewEnv(tb))
	says := map[string]string{"synopsis": node.Synopsis()}

	for _, sub := range node.Subs {
		says[sub.Name] = asked(node.Name, sub.Name)
	}

	if node.Flags != nil {
		says["flags"] = asked(node.Name)
	}

	for _, name := range slices.Sorted(maps.Keys(says)) {
		got := says[name]
		if want := MustRead(tb, filepath.Join(dir, name+".golden")); got != want {
			tb.Errorf("%s of %s =\n%s\nwant\n%s", name, node.Name, got, want)
		}
	}
}
