package assertcmd

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/verify"
)

// TestAssertPermissionsReadsNoForgeForACheckout: a run over a checkout
// builds no forge client, and a walk whose recording is not there says
// that and judges nothing.
func TestAssertPermissionsReadsNoForgeForACheckout(t *testing.T) {
	t.Parallel()

	checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)
	args := []string{"assert", "permissions", "--policy", checkout.policy, "--tree", checkout.root}

	e := newAssertEnv(clitest.NewEnv(t))
	e.NewForge = func() gh.Forge {
		t.Error("a run over a checkout built a forge client")

		return clitest.NoForge()
	}

	clitest.Said(t, e.ran(t, append(args, "--callers", checkout.root)),
		filepath.Join("testdata", "assert-said", "permissions-checkout.golden"), checkout.root, "CHECKOUT")
	clitest.Said(t, e.ran(t, append(args, "--org", "acme", "--snapshot", "/no/such")),
		filepath.Join("testdata", "assert-said", "permissions-no-recording.golden"), checkout.root, "CHECKOUT")
}

// TestAssertPublishedStreamGuards fails each write of a run whose report
// and progress go to two streams, in turn.
func TestAssertPublishedStreamGuards(t *testing.T) {
	t.Parallel()

	e := newAssertEnv(clitest.NewEnv(t))
	f := newPubFixture(t)
	liveStores().serve(e)

	e.sweep(t, []string{
		"assert", "published", "--policy", f.policy, "--repo", "acme/widget", "--subjects", f.subjects,
		"--package", ".tgz=@acme/widget@1.0.0", "--json",
	})
}

// TestAssertLeavesNoFetchBehind: the repositories a target fetched are
// gone when its walk ends.
func TestAssertLeavesNoFetchBehind(t *testing.T) {
	t.Run("chains", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		chains := chainsWorld(t, e)
		unprovenChains(e)

		clitest.LeavesNothing(t, func() {
			e.ran(t, []string{
				"assert", "chains", "--org", "acme", "--policy", chains.policy, "--trusted-root", chains.root,
			})
		})
	})

	// The two histories a full-depth walk reads: each release's pins, and
	// what a source verdict is held to.
	t.Run("evidence at full depth", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.proves(attestorBV{})

		repo := newLinkedRelease(t, clitest.ReleaseTag)
		e.fetches(t, map[string]*gittest.Repo{"acme/widget": repo.Repo})
		e.newDeepVerifier = func(
			_ *policy.Policy, tags assert.TagResolver, _ verify.BundleVerifier, history sourcechain.Histories,
		) (*assert.FullDepth, error) {
			_, pin := tags.TagCommit(t.Context(), "acme", "widget", clitest.ReleaseTag)
			_, read := history.History(t.Context(), verify.Repository{Owner: "acme", Name: "widget"})

			return nil, errors.Join(pin, read)
		}

		clitest.LeavesNothing(t, func() {
			_, closeAll, err := openFullDepth(t.Context(), e, enginePolicy(t), nil, true, t.Logf)
			if err != nil {
				t.Fatal(err)
			}

			closeAll(t.Output())
		})
	})

	t.Run("signer-certificates", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		signing := signingWorld(t, e, false, false, false)
		cp := filepath.Join(t.TempDir(), "checkpoint.json")

		clitest.LeavesNothing(t, func() {
			if got := e.ran(t, []string{
				"assert", "signer-certificates", "--policy", signing.policy, "--checkpoint", cp, "--start-at", "0",
				"--org", "acme", "--trusted-root", signing.root,
			}); got.Code != command.ExitOK {
				t.Errorf("the run ended %+v, want a pass", got)
			}
		})
	})
}
