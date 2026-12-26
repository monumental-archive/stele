// The --policy flag's own guards.

package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// policyModes is every mode that reads the policy document.
func policyModes() [][]string {
	return [][]string{
		{"verify", "release"},
		{"verify", "vsa"},
		{"verify", "source-vsa"},
		{"verify", "chain"},
		{"verify", "repro"},
		{"verify", "base"},
		{"verify", "policy"},
		{"emit", "chain"},
		{"emit", "chain-append"},
		{"emit", "vsa"},
		{"emit", "source-vsa"},
		{"emit", "manifest"},
		{"emit", "enrichment"},
		{"emit", "decision"},
		{"assert", "evidence"},
		{"assert", "blast-radius"},
		{"assert", "tags"},
		{"assert", "chains"},
		{"assert", "plans"},
		{"assert", "permissions"},
		{"assert", "signer-certificates"},
		{"assert", "published"},
		{"derive", "claims"},
		{"derive", "signer-digest"},
		{"derive", "classes"},
		{"derive", "subjects"},
		{"derive", "population"},
		{"derive", "inventories"},
		{"derive", "inventory-plan"},
		{"derive", "vex"},
		{"derive", "vex-subjects"},
		{"level", "build"},
		{"level"},
	}
}

// TestEveryPolicyModeTakesTheOneFlag (stele#494): there is one policy
// document, so every mode that reads it names it --policy, and no mode
// has either flag of the two-document era. A flag set refuses an
// unknown flag before it validates anything, so a mode that accepts
// --policy gets past it to a refusal of its own.
func TestEveryPolicyModeTakesTheOneFlag(t *testing.T) {
	t.Parallel()

	const undefined = "flag provided but not defined: "

	refusal := func(t *testing.T, mode []string, flag string) string {
		t.Helper()

		var stdout, stderr bytes.Buffer

		args := append(slices.Clone(mode), flag, "/no/such/policy.json")
		if code := runTree(t, clitest.NewEnv(t), args, &stdout, &stderr); code == command.ExitOK {
			t.Errorf("%s %s = exit 0 over a policy that does not exist", strings.Join(mode, " "), flag)
		}

		return stderr.String()
	}

	for _, mode := range policyModes() {
		t.Run(strings.Join(mode, " "), func(t *testing.T) {
			t.Parallel()

			if got := refusal(t, mode, "--policy"); strings.Contains(got, undefined) {
				t.Errorf("--policy is refused as unknown: %s", got)
			}

			for _, gone := range []string{"-assert-policy", "-verify-policy"} {
				if got := refusal(t, mode, "-"+gone); !strings.Contains(got, undefined+gone) {
					t.Errorf("-%s = %q, want it refused as unknown", gone, got)
				}
			}
		})
	}
}
