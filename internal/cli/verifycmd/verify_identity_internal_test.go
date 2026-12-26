// The report fact naming where a chain changed its source-signing
// identity (stele#389). With --json the walk's log line goes to stderr,
// so the report itself must carry the revision for a ledger to record,
// and must carry nothing when the chain never changed.

package verifycmd

import (
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

const (
	perRepoSAN = "https://github.com/acme/widget/.github/workflows/source-attest.yml@refs/heads/main"
	sharedSAN  = "https://github.com/acme/signer/.github/workflows/source-sign.yml@refs/heads/main"
)

// identityPolicy renders the shared test policy with source.identity
// set to current and, when legacy is set, a legacyIdentity.
func identityPolicy(t *testing.T, current, legacy string) string {
	t.Helper()

	old := `"identity": "https://github.com/{owner}/{repo}/.github/workflows/source-attest.yml@refs/heads/main",`
	if !strings.Contains(clitest.Policy, old) {
		t.Fatal("the test policy no longer carries the source identity this fixture rewrites")
	}

	repl := `"identity": "` + current + `",`
	if legacy != "" {
		repl += ` "legacyIdentity": {"identity": "` + legacy + `"},`
	}

	return strings.Replace(clitest.Policy, old, repl, 1)
}

func TestVerifyChainReportsTheIdentityChange(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		founder string // who signed the first link; the second is always the shared signer's
		changed bool
	}{
		"the chain changed signer": {founder: perRepoSAN, changed: true},
		"the chain never changed":  {founder: sharedSAN},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Each link signs under the policy in force when it was
			// signed; the walk then judges both under the moved one.
			moved := identityPolicy(t, sharedSAN, perRepoSAN)
			r := clitest.NewSourceRepo(t)
			r.Link(identityPolicy(t, tt.founder, ""), r.Commit("one"))

			tip := r.Commit("two")
			r.Link(moved, tip)

			got := walks(t, r, clitest.WritePolicy(t, moved))
			if got.Code != command.ExitOK {
				t.Fatalf("the walk ended %+v", got)
			}

			var said []string

			for _, f := range clitest.DecodeReport(t, got.Stdout).Facts {
				if f.Name == "links" || f.Name == "identityChangedAt" {
					said = append(said, f.Name+" "+f.Value)
				}
			}

			want := []string{"links 2"}
			if tt.changed {
				want = append(want, "identityChangedAt "+tip)
			}

			if !slices.Equal(said, want) {
				t.Errorf("the report states %q, want %q", said, want)
			}
		})
	}
}
