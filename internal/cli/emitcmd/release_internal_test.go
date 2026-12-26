// The release verdict `emit vsa` renders, over a release that verifies.

package emitcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// relSignerWF is the workflow the release world's provenance is signed by.
const relSignerWF = "acme/signer/.github/workflows/sign.yml"

// TestEmitVSAWritesThePredicate drives `emit vsa` over the same world:
// the predicate goes to the named file whole, and to the stream when
// unnamed. The rendered document is the engine's; what this pins is
// that the verb writes it where it was asked to.
func TestEmitVSAWritesThePredicate(t *testing.T) {
	w := clitest.NewReleaseWorld()

	px := clitest.NewInputs(t)
	manifests := w.Manifests(t)

	args := func(extra ...string) []string {
		return append([]string{
			"emit", "vsa",
			"--policy", px.Policy, "--trusted-root", px.Root,
			"--repo", "acme/widget", "--tag", clitest.ReleaseTag, "--git-dir", "the-seam-names-it",
			"--subjects", manifests.Subjects, "--sboms", manifests.SBOMs,
			"--signer-digest", clitest.SignerPin, "--machinery-digest", clitest.MachineryPin,
			"--policy-uri", "https://github.com/acme/canon/blob/x/slsa/policy.json",
		}, extra...)
	}

	t.Run("to a named file", func(t *testing.T) {
		e := scriptedEmit(t, w.BV, w.Store)
		e.tagsRelease()

		out := filepath.Join(t.TempDir(), "vsa.json")

		var stdout, stderr bytes.Buffer

		if code := e.run(t.Context(), args("--out", out), &stdout, &stderr); code != command.ExitOK {
			t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
		}

		written, err := os.ReadFile(out)
		if err != nil {
			t.Fatalf("the predicate was not written: %v", err)
		}

		if !strings.Contains(string(written), `"verificationResult":"PASSED"`) {
			t.Errorf("predicate = %s, want the passing verdict", written)
		}

		if !strings.HasSuffix(string(written), "\n") {
			t.Error("the written predicate carries no trailing newline")
		}

		if !strings.Contains(stdout.String(), out) {
			t.Errorf("stdout = %q, want it to name where the predicate went", stdout.String())
		}
	})

	t.Run("to the stream when unnamed", func(t *testing.T) {
		e := scriptedEmit(t, w.BV, w.Store)
		e.tagsRelease()

		var stdout, stderr bytes.Buffer

		if code := e.run(t.Context(), args(), &stdout, &stderr); code != command.ExitOK {
			t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
		}

		if !strings.Contains(stdout.String(), `"verificationResult":"PASSED"`) {
			t.Errorf("stdout = %q, want the predicate", stdout.String())
		}

		if !strings.Contains(stdout.String(), clitest.ReleaseRev) {
			t.Errorf("stdout = %q, want the source revision reported", stdout.String())
		}
	})

	t.Run("an unwritable --out refuses", func(t *testing.T) {
		e := scriptedEmit(t, w.BV, w.Store)
		e.tagsRelease()

		var stdout, stderr bytes.Buffer

		out := filepath.Join(t.TempDir(), "absent", "vsa.json")

		code := e.run(t.Context(), args("--out", out), &stdout, &stderr)
		if code != command.ExitRefused || !strings.Contains(stderr.String(), "writing the predicate") {
			t.Fatalf("Run = %d, stderr %q — want the write refusal", code, stderr.String())
		}
	})
}

// TestEmitVSAWithAPlan pins the same input on the verb that renders
// the verdict: `emit vsa` runs the identical engine, so the plan
// reaches it through the identical flag — one description, one
// loader, no second spelling of what the denominator is.
func TestEmitVSAWithAPlan(t *testing.T) {
	w := clitest.NewReleaseWorld()
	e := scriptedEmit(t, w.BV, w.Store)
	e.tagsRelease()

	px := clitest.NewInputs(t)
	subjects := w.Manifests(t).Subjects

	viewSHA := chain.SHA256Hex([]byte("the release view"))
	dir := t.TempDir()
	sboms, plan := filepath.Join(dir, "sboms.sha256"), filepath.Join(dir, "plan.sha256")

	clitest.WriteTree(t, dir, map[string]string{
		"sboms.sha256": w.SBOMSHA + "  app.spdx.json\n" + viewSHA + "  widget-1.2.3.spdx.json\n",
		"plan.sha256":  w.SBOMSHA + "  app.spdx.json\n",
	})

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"emit", "vsa",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", clitest.ReleaseTag, "--git-dir", "the-seam-names-it",
		"--subjects", subjects, "--sboms", sboms, "--inventories", plan,
		"--signer-digest", clitest.SignerPin, "--machinery-digest", clitest.MachineryPin,
		"--policy-uri", "https://github.com/acme/canon/blob/x/slsa/policy.json",
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}

	if !strings.Contains(stdout.String(), `"verificationResult":"PASSED"`) {
		t.Errorf("stdout = %q, want the predicate", stdout.String())
	}
}
