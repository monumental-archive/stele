// The output-stream guards, swept rather than sampled. Every command
// here writes several times — progress lines, a refusal, a report
// document — and each write has its own guard returning command.ExitIO. A
// sampled test covers the first one and leaves the rest looking like
// success, which is the exact failure the guards exist to prevent: a
// tool whose job is asserting facts must not report success after
// failing to say what it found.

package assertcmd

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
)

// TestAssertStreamGuards sweeps every assert target in both output
// shapes and in the three verdicts, because the verdict decides how
// many lines are written and therefore how many guards exist.
func TestAssertStreamGuards(t *testing.T) {
	t.Run("image-facts passing", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.pulls(cleanOCI())
		e.handsFacts(`{"rev": "abc"}`)
		e.sweep(t, []string{"assert", "image-facts"})
	})

	t.Run("image-facts drifted", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.pulls(cleanOCI())
		e.handsFacts(`{"rev": "zzz"}`)
		e.sweep(t, []string{"assert", "image-facts"})
	})

	t.Run("image-facts blind", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.pulls(clitest.ScriptedOCI{IndexErr: io.ErrClosedPipe})
		e.handsFacts(`{"rev": "abc"}`)
		e.sweep(t, []string{"assert", "image-facts"})
	})

	t.Run("image-facts blind as json", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.pulls(clitest.ScriptedOCI{IndexErr: io.ErrClosedPipe})
		e.handsFacts(`{"rev": "abc"}`)
		e.sweep(t, []string{"assert", "image-facts", "--json"})
	})

	t.Run("image-facts missing env", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.pulls(cleanOCI())
		e.sweep(t, []string{"assert", "image-facts"})
	})

	t.Run("evidence over a snapshot", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		snap := evidenceSnapshot(t)
		e.sweep(t, []string{"assert", "evidence", "--org", "acme", "--policy", snap.Policy, "--snapshot", snap.Dir})
	})

	t.Run("evidence usage refusal", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.sweep(t, []string{"assert", "evidence"})
	})

	t.Run("evidence walk torn", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		policy := evidenceSnapshot(t).Policy
		e.sweep(t, []string{
			"assert", "evidence", "--org", "acme", "--policy", policy, "--snapshot", t.TempDir(),
		})
	})

	t.Run("blast-radius over a snapshot", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		blast := blastSnapshot(t)
		clitest.WithScanner(e.Env, clitest.ScriptedScanner{Report: `{"results": []}`})
		e.sweep(t, []string{
			"assert", "blast-radius", "--org", "acme", "--policy", blast.Policy, "--vex", blast.vex, "--snapshot", blast.Dir,
		})
	})

	t.Run("blast-radius usage refusal", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.sweep(t, []string{"assert", "blast-radius"})
	})

	t.Run("blast-radius walk torn", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		blast := blastSnapshot(t)
		clitest.WithScanner(e.Env, clitest.ScriptedScanner{Report: `{"results": []}`})
		e.sweep(t, []string{
			"assert", "blast-radius", "--org", "acme", "--policy", blast.Policy, "--vex", blast.vex,
			"--snapshot", t.TempDir(),
		})
	})

	t.Run("tags over a fetched history", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		policy := tagsWorld(t, e)
		e.provesTags(scriptedTagVerifier{})
		root := filepath.Join(t.TempDir(), "root.json")

		if err := os.WriteFile(root, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}

		e.sweep(t, []string{
			"assert", "tags", "--repo", "acme/widget", "--policy", policy, "--trusted-root", root,
		})
	})

	t.Run("tags usage refusal", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.sweep(t, []string{"assert", "tags"})
	})

	t.Run("tags walk torn", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		// A repository whose history is not there to fetch.
		e.fetches(t, nil)
		policy := tagsPolicy(t)
		e.provesTags(scriptedTagVerifier{})
		root := filepath.Join(t.TempDir(), "root.json")

		if err := os.WriteFile(root, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}

		e.sweep(t, []string{
			"assert", "tags", "--repo", "acme/widget", "--policy", policy, "--trusted-root", root,
		})
	})

	t.Run("plans passing", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		plans := writePlansFixtures(t, `[{"class": "wasm-npm", "doc": "sbom-npm-lab-wasm"}]`)
		e.sweep(t, []string{
			"assert", "plans", "--policy", plans.policy, "--classes", "wasm-npm", plans.plan,
		})
	})

	t.Run("plans drifted", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		plans := writePlansFixtures(t, `[{"class": "wasm-npm", "doc": "sbom-cargo-lab-wasm"}]`)
		e.sweep(t, []string{
			"assert", "plans", "--policy", plans.policy, "--classes", "wasm-npm", plans.plan,
		})
	})

	t.Run("plans drifted as json", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		plans := writePlansFixtures(t, `[{"class": "wasm-npm", "doc": "sbom-cargo-lab-wasm"}]`)
		e.sweep(t, []string{
			"assert", "plans", "--json", "--policy", plans.policy,
			"--classes", "wasm-npm", plans.plan,
		})
	})

	t.Run("plans usage refusal", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.sweep(t, []string{"assert", "plans"})
	})

	t.Run("permissions passing", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)
		e.sweep(t, []string{
			"assert", "permissions", "--policy", checkout.policy, "--tree", checkout.root, "--callers", checkout.root,
		})
	})

	t.Run("permissions short of the ask", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		checkout := permissionsCheckout(t, permissionsCLIShortCaller)
		e.sweep(t, []string{
			"assert", "permissions", "--policy", checkout.policy, "--tree", checkout.root, "--callers", checkout.root,
		})
	})

	t.Run("permissions short of the ask as json", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		checkout := permissionsCheckout(t, permissionsCLIShortCaller)
		e.sweep(t, []string{
			"assert", "permissions", "--json", "--policy", checkout.policy, "--tree", checkout.root, "--callers", checkout.root,
		})
	})

	t.Run("permissions usage refusal", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.sweep(t, []string{"assert", "permissions"})
	})

	t.Run("permissions policy refusal", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.sweep(t, []string{
			"assert", "permissions", "--policy", filepath.Join(t.TempDir(), "ghost.json"),
		})
	})

	t.Run("permissions walk torn", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)
		e.sweep(t, []string{
			"assert", "permissions", "--policy", checkout.policy, "--tree", checkout.root, "--org", "acme",
			"--snapshot", t.TempDir(),
		})
	})

	t.Run("permissions engine refusal", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		checkout := permissionsCheckout(t, permissionsCLIGrantingCaller)
		e.sweep(t, []string{
			"assert", "permissions", "--policy", checkout.policy, "--tree", emptyTreeCheckout(t), "--callers", checkout.root,
		})
	})

	t.Run("an unknown target", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.sweep(t, []string{"assert", "conjure"})
	})

	t.Run("inventory as json", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.sweep(t, []string{"assert", "inventory", "--json", writeInventoryDoc(t, "amd64.spdx.json", admissibleImage)})
	})

	t.Run("advisories", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		f := advisoryFixture(t, scanConfig+calledFinding, "affected")
		e.sweep(t, []string{"assert", "advisories", "--scan", f.scan, "--vex", f.vex, "--subject", "."})
	})

	t.Run("no target", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.sweep(t, []string{"assert"})
	})
}

// TestLoaderStreamGuards sweeps the three input loaders' own refusal
// writes: each reports a malformed committed file, and each has its own
// stream guard.
func TestLoaderStreamGuards(t *testing.T) {
	t.Run("a malformed debt file", func(t *testing.T) {
		policyPath := evidenceSnapshot(t).Policy

		debt := filepath.Join(t.TempDir(), "debt.txt")
		if err := os.WriteFile(debt, []byte("no parentheses here\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		newAssertEnv(clitest.NewEnv(t)).sweep(t, []string{
			"assert", "evidence", "--org", "acme", "--policy", policyPath, "--debt", debt,
		})
	})

	t.Run("a vex path that is not a directory", func(t *testing.T) {
		policyPath := blastSnapshot(t).Policy

		notADir := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}

		newAssertEnv(clitest.NewEnv(t)).sweep(t, []string{
			"assert", "blast-radius", "--org", "acme", "--policy", policyPath, "--vex", notADir,
		})
	})

	t.Run("signatures owed with no trusted root", func(t *testing.T) {
		policyPath := tagsPolicy(t)

		newAssertEnv(clitest.NewEnv(t)).sweep(t, []string{"assert", "tags", "--repo", "acme/widget", "--policy", policyPath})
	})
}
