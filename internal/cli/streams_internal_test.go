// The output-stream guards, swept rather than sampled. Every command
// here writes several times — progress lines, a refusal, a report
// document — and each write has its own guard returning command.ExitIO. A
// sampled test covers the first one and leaves the rest looking like
// success, which is the exact failure the guards exist to prevent: a
// tool whose job is asserting facts must not report success after
// failing to say what it found.

package cli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
)

// TestVerifyStreamGuards sweeps the verify verb's four modes in the
// three shapes that write differently: a passing run, a refusal, and
// the --json document.
func TestVerifyStreamGuards(t *testing.T) {
	px := files(t)

	base := []string{
		"--policy", px.policy, "--trusted-root", px.root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	}

	t.Run("a passing vsa run", func(t *testing.T) {
		e := scriptedVerify(t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{})
		e.sweep(t, append([]string{"verify", "vsa"}, base...))
	})

	t.Run("a passing vsa run as json", func(t *testing.T) {
		e := scriptedVerify(t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{})
		e.sweep(t, append([]string{"verify", "vsa", "--json"}, base...))
	})

	t.Run("a refused release run", func(t *testing.T) {
		e := scriptedVerify(
			t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{Err: io.ErrClosedPipe},
		)
		e.sweep(t, append([]string{"verify", "release", "--sboms", px.subjects}, base...))
	})

	t.Run("a refused release run as json", func(t *testing.T) {
		e := scriptedVerify(
			t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{Err: io.ErrClosedPipe},
		)
		e.sweep(t, append([]string{"verify", "release", "--json", "--sboms", px.subjects}, base...))
	})

	t.Run("a usage refusal", func(t *testing.T) {
		e := scriptedVerify(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
		e.sweep(t, []string{"verify", "vsa", "--policy", px.policy, "--trusted-root", px.root})
	})

	t.Run("a chain walk that cannot open history", func(t *testing.T) {
		e := scriptedVerify(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
		e.sweep(t, []string{
			"verify", "chain", "--policy", px.policy, "--trusted-root", px.root,
			"--repo", "acme/widget", "--git-dir", t.TempDir(),
		})
	})
}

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
		e.sweep(t, []string{"assert", "evidence", "--org", "acme", "--policy", snap.policy, "--snapshot", snap.dir})
	})

	t.Run("evidence usage refusal", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.sweep(t, []string{"assert", "evidence"})
	})

	t.Run("evidence walk torn", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		policy := evidenceSnapshot(t).policy
		e.sweep(t, []string{
			"assert", "evidence", "--org", "acme", "--policy", policy, "--snapshot", t.TempDir(),
		})
	})

	t.Run("blast-radius over a snapshot", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		blast := blastSnapshot(t)
		withScanner(e.Env, cliScanner{out: `{"results": []}`})
		e.sweep(t, []string{
			"assert", "blast-radius", "--org", "acme", "--policy", blast.policy, "--vex", blast.vex, "--snapshot", blast.dir,
		})
	})

	t.Run("blast-radius usage refusal", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.sweep(t, []string{"assert", "blast-radius"})
	})

	t.Run("blast-radius walk torn", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		blast := blastSnapshot(t)
		withScanner(e.Env, cliScanner{out: `{"results": []}`})
		e.sweep(t, []string{
			"assert", "blast-radius", "--org", "acme", "--policy", blast.policy, "--vex", blast.vex,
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

	t.Run("no target", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.sweep(t, []string{"assert"})
	})
}

// TestDeriveStreamGuards sweeps the derive verb: its dispatch, and the
// two modes' refusals.
func TestDeriveStreamGuards(t *testing.T) {
	t.Run("no mode", func(t *testing.T) {
		newDeriveTestEnv(t).sweep(t, []string{"derive"})
	})

	t.Run("an unknown mode", func(t *testing.T) {
		newDeriveTestEnv(t).sweep(t, []string{"derive", "conjure"})
	})

	t.Run("version without a clone", func(t *testing.T) {
		newDeriveTestEnv(t).sweep(t, []string{"derive", "version"})
	})

	t.Run("notes without a clone", func(t *testing.T) {
		newDeriveTestEnv(t).sweep(t, []string{"derive", "notes"})
	})

	t.Run("sbom without a binary", func(t *testing.T) {
		newDeriveTestEnv(t).sweep(t, []string{"derive", "sbom"})
	})
}
