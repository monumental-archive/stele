// The release leg's passing path, end to end through the command. The
// cryptography is the only thing stood in for: clitest.TruthfulBV checks
// the identity and the covered digest as the real boundary does, and
// internal/trust proves the signatures themselves against real signed
// material. Everything above it (the policy, the provenance content, the
// decision, the coverage close) is the code a stranger runs.

package verifycmd

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// TestVerifyReleasePasses drives the release mode over that world:
// exit 0, and the report carries the source revision — the one
// fact the orchestration layer reads back.
func TestVerifyReleasePasses(t *testing.T) {
	w := clitest.NewReleaseWorld()
	e := scriptedVerify(t, w.BV, w.Store)

	px := clitest.NewInputs(t)
	manifests := w.Manifests(t)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"verify", "release", "--json",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", clitest.ReleaseTag,
		"--subjects", manifests.Subjects, "--sboms", manifests.SBOMs,
		"--signer-digest", clitest.SignerPin, "--machinery-digest", clitest.MachineryPin,
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}

	doc := clitest.DecodeReport(t, stdout.String())
	if doc.Verdict == nil || *doc.Verdict != "PASS" {
		t.Fatalf("verdict = %v, want PASS", doc.Verdict)
	}

	if got := factOf(doc, "sourceRevision"); got != clitest.ReleaseRev {
		t.Fatalf("sourceRevision = %q, want %q", got, clitest.ReleaseRev)
	}

	if doc.Population == nil || doc.Population.Size == nil || *doc.Population.Size != 2 {
		t.Fatalf("population = %+v, want the two release subjects", doc.Population)
	}
}

// TestVerifyReleaseWithNoDecision: a policy that declares no decision asks
// for no SBOM, and says how far the subjects reach.
func TestVerifyReleaseWithNoDecision(t *testing.T) {
	w := clitest.NewReleaseWorld()

	got := scriptedVerify(t, w.BV, w.Store).ran(t, []string{
		"verify", "release", "--json",
		"--policy", clitest.UndecidedPolicy(t), "--trusted-root", clitest.NewInputs(t).Root,
		"--repo", "acme/widget", "--tag", clitest.ReleaseTag, "--subjects", w.Manifests(t).Subjects,
		"--signer-digest", clitest.SignerPin, "--machinery-digest", clitest.MachineryPin,
	})
	if got.Code != command.ExitOK {
		t.Fatalf("%+v, want a pass", got)
	}

	if doc := clitest.DecodeReport(t, got.Stdout); factOf(doc, "coverage") != "listed" {
		t.Errorf("coverage = %q, want listed: the policy says nothing of how a release states its contents",
			factOf(doc, "coverage"))
	}
}

// TestVerifyReleaseWithAPlan drives the release mode as a release
// shipping per-artifact inventories runs it (stele#158): the planned
// inventory carries the decision, the release view beside it carries
// none, and the verdict aggregates over the plan rather than
// demanding one decision for the whole release.
func TestVerifyReleaseWithAPlan(t *testing.T) {
	w := clitest.NewReleaseWorld()
	e := scriptedVerify(t, w.BV, w.Store)

	px := clitest.NewInputs(t)
	subjects := w.Manifests(t).Subjects

	viewSHA := chain.SHA256Hex([]byte("the release view"))
	sboms := tempFile(t, "sboms.sha256",
		w.SBOMSHA+"  app.spdx.json\n"+viewSHA+"  widget-1.2.3.spdx.json\n")
	plan := tempFile(t, "plan.sha256", w.SBOMSHA+"  app.spdx.json\n")

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"verify", "release", "--json",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", clitest.ReleaseTag,
		"--subjects", subjects, "--sboms", sboms, "--inventories", plan,
		"--signer-digest", clitest.SignerPin, "--machinery-digest", clitest.MachineryPin,
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}

	doc := clitest.DecodeReport(t, stdout.String())
	if doc.Verdict == nil || *doc.Verdict != "PASS" {
		t.Fatalf("verdict = %v, want PASS", doc.Verdict)
	}
}

// TestVerifyReleasePlanRefusals pins the plan flag's own surface: a
// plan that cannot be read, one that names nothing, and one naming a
// document the release does not carry.
func TestVerifyReleasePlanRefusals(t *testing.T) {
	w := clitest.NewReleaseWorld()

	px := clitest.NewInputs(t)
	manifests := w.Manifests(t)

	tests := []struct {
		name string
		plan func(t *testing.T) string
		want int
	}{
		{
			"a plan file that is not there",
			func(t *testing.T) string { t.Helper(); return filepath.Join(t.TempDir(), "absent.sha256") },
			command.ExitUsage,
		},
		{
			"a plan that names nothing",
			func(t *testing.T) string {
				t.Helper()
				return tempFile(t, "empty.sha256", "\n")
			},
			command.ExitUsage,
		},
		{
			"a plan line that is not a sha256sum record",
			func(t *testing.T) string {
				t.Helper()
				return tempFile(t, "bad.sha256", "not a record\n")
			},
			command.ExitUsage,
		},
		{
			"a plan naming a document the release does not carry",
			func(t *testing.T) string {
				t.Helper()

				return tempFile(t, "absent-doc.sha256",
					chain.SHA256Hex([]byte("never shipped"))+"  sbom-npm-widget-1.2.3.spdx.json\n")
			},
			command.ExitRefused,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := scriptedVerify(t, w.BV, w.Store)

			var stdout, stderr bytes.Buffer

			code := e.run(t.Context(), []string{
				"verify", "release",
				"--policy", px.Policy, "--trusted-root", px.Root,
				"--repo", "acme/widget", "--tag", clitest.ReleaseTag,
				"--subjects", manifests.Subjects, "--sboms", manifests.SBOMs, "--inventories", tt.plan(t),
				"--signer-digest", clitest.SignerPin, "--machinery-digest", clitest.MachineryPin,
			}, &stdout, &stderr)
			if code != tt.want {
				t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s", code, tt.want, stdout.String(), stderr.String())
			}
		})
	}
}
