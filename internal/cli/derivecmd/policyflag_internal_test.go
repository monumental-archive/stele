package derivecmd

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// TestModesRefuseAnUndeclaredSection: loading is by declared obligation,
// so the smallest document loads everywhere, and each mode refuses, by
// name, the section it needs and the policy does not declare. None may
// panic, pass, or derive without it.
func TestModesRefuseAnUndeclaredSection(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	smallest := clitest.WritePolicy(t, "{"+clitest.MinimalMembers+"}")
	lines := filepath.Join(dir, "lines")
	write(t, lines, strings.Repeat("a", 64)+"  app.tar.gz\n")
	pin := strings.Repeat("a", 40)
	repo := []string{"--repo", "acme/widget"}

	for _, tt := range []struct {
		mode string
		args []string
		want string
	}{
		{
			deriveClaims,
			append([]string{"--branch", "main", "--canon-root", dir, "--canon-digest", pin}, repo...),
			"the policy declares no source.claims table",
		},
		{deriveClasses, []string{"--classes", "a"}, "the policy declares no evidence section"},
		{
			deriveSubjects,
			[]string{"--class", "a", "--expected", lines, "--dir", dir},
			"the policy declares no evidence section",
		},
		{
			deriveInventoryPlan,
			[]string{"--class", "a"},
			"the policy declares no evidence section",
		},
		{
			deriveInventories,
			append([]string{
				"--classes", "a", "--version", "1.0.0", "--created", "2026-01-01T00:00:00Z", "--out-dir", dir,
			}, repo...),
			"the policy declares no evidence section",
		},
		{
			deriveVEX,
			[]string{"--subjects", "p=i", "--vex", dir, "--id", "i", "--released", "2026-01-01T00:00:00Z"},
			"declares no blastRadius section",
		},
		{
			deriveVEXSubjects,
			append([]string{"--decision", lines}, repo...),
			"declares no blastRadius section",
		},
	} {
		t.Run(tt.mode, func(t *testing.T) {
			t.Parallel()

			got := newDeriveTestEnv(t).ran(t, append([]string{"derive", tt.mode, "--policy", smallest}, tt.args...))
			if got.Code == command.ExitOK || !strings.Contains(got.Stderr, tt.want) {
				t.Fatalf("derive %s = %+v, want a refusal saying %q", tt.mode, got, tt.want)
			}
		})
	}
}
