// `derive vex-subjects` through the verb: the argument surface, the
// document it places, and the write guards on every stream it uses.
// The derivation itself is the engine's (internal/vexsubjects); what
// is pinned here is that the verb reaches it with the org's own
// declarations and reports what it found.

package derivecmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh/ghtest"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/vexsubjects"
)

// decidedFiles is a replayable org and one decision about it: the
// snapshot, its policy, and the decision document.
type decidedFiles struct {
	dir, policy, decision string
}

// vexSubjectsSnapshot writes a replayable org: one release shipping an
// attested inventory that names the decided package, its checksum
// manifest, and one release that ships neither.
func vexSubjectsSnapshot(t *testing.T) decidedFiles {
	t.Helper()

	dir := t.TempDir()
	sbom := `{"spdxVersion": "SPDX-2.3"}`
	digest := chain.SHA256Hex([]byte(sbom))
	sums := strings.Repeat("a", 64) + "  widget-1.0.0.tar.gz\n" +
		strings.Repeat("b", 64) + "  app.spdx.json\n"
	listing := string(clitest.MustMarshal(t, ghtest.Listing([]string{"app.spdx.json", "checksums.txt"}, nil)))

	files := map[string]string{
		"snap/acme/repos.json":                                  `[{"name": "widget"}]`,
		"snap/acme/widget/tags.json":                            `["v1.0.0"]`,
		"snap/acme/widget/releases/v1.0.0/assets.json":          listing,
		"snap/acme/widget/releases/v1.0.0/assets/app.spdx.json": sbom,
		"snap/acme/widget/releases/v1.0.0/assets/checksums.txt": sums,
		"snap/acme/widget/attestations/" + digest + ".json":     `[{"bundle": 1}]`,
		"policy.json": `{` + clitest.MinimalMembers + `, "evidence": {"sbomSuffix": ".spdx.json", ` +
			`"checksums": "checksums.txt", "umbrellaBundle": "attestations.intoto.jsonl", ` +
			`"manifestAsset": "evidence-manifest.json", ` +
			`"classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}}, ` +
			`"blastRadius": {"osEcosystems": ["debian"]}}`,
		"decision.openvex.json": `{"@context": "https://openvex.dev/ns/v0.2.0", "timestamp": "2026-01-01T00:00:00Z",
	  "statements": [{"vulnerability": {"name": "RUSTSEC-2021-0127"}, "status": "not_affected",
	   "products": [{"@id": "pkg:cargo/serde_cbor@0.11.2"}]}]}`,
	}

	for path, content := range files {
		full := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return decidedFiles{
		dir:      filepath.Join(dir, "snap"),
		policy:   filepath.Join(dir, "policy.json"),
		decision: filepath.Join(dir, "decision.openvex.json"),
	}
}

// vexSubjectsScan is the scripted scan: the inventory carries the
// decided package version.
const vexSubjectsScan = `{"results": [{"packages": [{
  "package": {"name": "serde_cbor", "version": "0.11.2", "ecosystem": "crates.io"},
  "vulnerabilities": [{"id": "RUSTSEC-2021-0127", "affected": []}]}]}]}`

func TestDeriveVEXSubjectsEndToEnd(t *testing.T) {
	snap := vexSubjectsSnapshot(t)
	e := newDeriveTestEnv(t)
	clitest.WithScanner(e.Env, clitest.ScriptedScanner{Report: vexSubjectsScan})

	out := filepath.Join(t.TempDir(), "subjects.json")

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"derive", "vex-subjects", "--org", "acme", "--policy", snap.policy,
		"--decision", snap.decision, "--snapshot", snap.dir, "--out", out,
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}

	written, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("the document was not written: %v", err)
	}

	plan, err := jsonx.DecodeBytes[vexsubjects.Plan](written)
	if err != nil {
		t.Fatalf("the plan does not decode: %v\n%s", err, written)
	}

	if len(plan.Cells) != 1 || len(plan.Held) != 0 || len(plan.Refused) != 0 {
		t.Fatalf("plan = %+v, want one cell and nothing held or refused", plan)
	}

	cell := plan.Cells[0]
	if len(cell.Releases) != 1 || cell.Releases[0].Subject() != "widget@v1.0.0" {
		t.Fatalf("releases = %+v, want the affected release", cell.Releases)
	}

	if want := strings.Repeat("a", 64) + "  widget-1.0.0.tar.gz\n" + strings.Repeat("b", 64) +
		"  app.spdx.json"; cell.Subjects != want {
		t.Errorf("subjects = %q, want the release's whole manifest as sha256sum lines", cell.Subjects)
	}

	if cell.Decision != snap.decision || cell.Slug != "decision" {
		t.Errorf("decision = %q slug = %q, want the document it was derived for", cell.Decision, cell.Slug)
	}

	// The verb says what it found on the progress stream: a derivation
	// nobody can read is one nobody can check.
	if !strings.Contains(stdout.String(), "widget@v1.0.0") {
		t.Errorf("stdout = %q, want the affected release named", stdout.String())
	}
}

// TestDeriveVEXSubjectsRefusals pins the argument surface and the two
// refusals the verb owns: a policy that cannot answer the join, and a
// decision reaching no published release.
func TestDeriveVEXSubjectsRefusals(t *testing.T) {
	snap := vexSubjectsSnapshot(t)

	// A policy with a key this build does not have: the leg that fails
	// with the file already open.
	unread := filepath.Join(t.TempDir(), "unread-policy.json")
	if err := os.WriteFile(unread, []byte(`{"surprise": true}`), 0o600); err != nil {
		t.Fatalf("writing the policy: %v", err)
	}

	tests := []struct {
		name string
		args []string
		want int
		says string
	}{
		{
			name: "no policy",
			args: []string{"derive", "vex-subjects", "--org", "acme"},
			want: command.ExitUsage,
		},
		{
			name: "no decision",
			args: []string{"derive", "vex-subjects", "--org", "acme", "--policy", snap.policy},
			want: command.ExitUsage,
		},
		{
			name: "no population",
			args: []string{"derive", "vex-subjects", "--policy", snap.policy, "--decision", snap.decision},
			want: command.ExitUsage,
		},
		{
			name: "two populations",
			args: []string{
				"derive", "vex-subjects", "--policy", snap.policy, "--decision", snap.decision,
				"--org", "acme", "--repo", "acme/widget",
			},
			want: command.ExitUsage,
		},
		{
			name: "a repo that is not owner/name",
			args: []string{"derive", "vex-subjects", "--policy", snap.policy, "--decision", snap.decision, "--repo", "widget"},
			want: command.ExitUsage,
		},
		{
			name: "a decision document that is not there",
			args: []string{
				"derive", "vex-subjects", "--org", "acme", "--policy", snap.policy,
				"--decision", filepath.Join(t.TempDir(), "absent.openvex.json"), "--snapshot", snap.dir,
			},
			want: command.ExitRefused,
		},
		{
			name: "a policy that is not there",
			args: []string{
				"derive", "vex-subjects", "--org", "acme",
				"--policy", filepath.Join(t.TempDir(), "absent.json"),
				"--decision", snap.decision, "--snapshot", snap.dir,
			},
			want: command.ExitRefused,
			// The loader is shared with `stele level`; this verb keeps
			// its own name on its own failures (stele#260).
			says: "derive vex-subjects: reading the policy (--policy): open ",
		},
		{
			name: "a policy this build cannot read",
			args: []string{
				"derive", "vex-subjects", "--org", "acme", "--policy", unread,
				"--decision", snap.decision, "--snapshot", snap.dir,
			},
			want: command.ExitRefused,
			// The decode leg of the same guard: the loader owns the
			// path, the caller owns the verb.
			says: "derive vex-subjects: " + unread + ": policy:",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newDeriveTestEnv(t)
			clitest.WithScanner(e.Env, clitest.ScriptedScanner{Report: vexSubjectsScan})

			var stdout, stderr bytes.Buffer

			if code := e.run(t.Context(), tt.args, &stdout, &stderr); code != tt.want {
				t.Fatalf("Run = %d, want %d; stderr: %s", code, tt.want, stderr.String())
			}

			if tt.says != "" && !strings.Contains(stderr.String(), tt.says) {
				t.Errorf("the refusal does not say %q:\nstderr: %s", tt.says, stderr.String())
			}
		})
	}
}

// TestDeriveVEXSubjectsWithoutBlastRadius pins the policy guard: the
// base-layer classification the join reads is declared in the
// blastRadius section, and a policy without one cannot answer it.
func TestDeriveVEXSubjectsWithoutBlastRadius(t *testing.T) {
	snap := vexSubjectsSnapshot(t)
	e := newDeriveTestEnv(t)
	clitest.WithScanner(e.Env, clitest.ScriptedScanner{Report: vexSubjectsScan})

	policy := filepath.Join(t.TempDir(), "policy.json")
	body := `{` + clitest.MinimalMembers + `, "evidence": {"sbomSuffix": ".spdx.json", ` +
		`"checksums": "checksums.txt", "umbrellaBundle": "attestations.intoto.jsonl", ` +
		`"manifestAsset": "evidence-manifest.json", ` +
		`"classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}}}`

	if err := os.WriteFile(policy, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"derive", "vex-subjects", "--org", "acme", "--policy", policy,
		"--decision", snap.decision, "--snapshot", snap.dir,
	}, &stdout, &stderr)
	if code != command.ExitRefused {
		t.Fatalf("Run = %d, want %d; stderr: %s", code, command.ExitRefused, stderr.String())
	}

	if !strings.Contains(stderr.String(), "declares no blastRadius section") {
		t.Errorf("stderr = %q, want the undeclared-section refusal", stderr.String())
	}
}

// TestDeriveVEXSubjectsReachingNothing pins the bound-to-nothing
// refusal end to end: a decision no published release ships is a claim
// with no subject, and signing one would bind a judgment to nothing.
func TestDeriveVEXSubjectsReachingNothing(t *testing.T) {
	snap := vexSubjectsSnapshot(t)
	e := newDeriveTestEnv(t)
	clitest.WithScanner(e.Env, clitest.ScriptedScanner{Report: `{"results": []}`})

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"derive", "vex-subjects", "--org", "acme", "--policy", snap.policy,
		"--decision", snap.decision, "--snapshot", snap.dir,
	}, &stdout, &stderr)
	if code != command.ExitRefused {
		t.Fatalf("Run = %d, want %d; stderr: %s", code, command.ExitRefused, stderr.String())
	}

	if !strings.Contains(stderr.String(), "no published release ships a package") {
		t.Errorf("stderr = %q, want the bound-to-nothing refusal", stderr.String())
	}
}

// TestDeriveVEXSubjectsOutsideThePattern (stele#677): a published
// release whose tag is no release tag is reached by no decision, and the
// run says how many it left out. The same snapshot with no pattern
// declared is TestDeriveVEXSubjectsEndToEnd.
func TestDeriveVEXSubjectsOutsideThePattern(t *testing.T) {
	snap := vexSubjectsSnapshot(t)
	e := newDeriveTestEnv(t)
	clitest.WithScanner(e.Env, clitest.ScriptedScanner{Report: vexSubjectsScan})

	policy, err := os.ReadFile(snap.policy)
	if err != nil {
		t.Fatal(err)
	}

	bounded := strings.Replace(string(policy), `"evidence": {`, `"tags": {"tagPattern": "^pkg-v[0-9]", `+
		`"taggerName": "mint[bot]", "identityPattern": "^https://github\\.com/acme/", `+
		`"proofFloor": {"floor": "certificate-transparency"}}, "evidence": {`, 1)
	if err := os.WriteFile(snap.policy, []byte(bounded), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"derive", "vex-subjects", "--org", "acme", "--policy", snap.policy,
		"--decision", snap.decision, "--snapshot", snap.dir,
	}, &stdout, &stderr)
	if code != command.ExitRefused {
		t.Fatalf("Run = %d, want %d; stderr: %s", code, command.ExitRefused, stderr.String())
	}

	const counted = "derive: vex-subjects: widget: 1 published release(s) outside tags.tagPattern, not judged"
	if !strings.Contains(stderr.String(), counted) {
		t.Errorf("stderr = %q, want %q", stderr.String(), counted)
	}

	if !strings.Contains(stderr.String(), "no published release ships a package") {
		t.Errorf("stderr = %q, want the bound-to-nothing refusal", stderr.String())
	}
}

// TestDeriveVEXSubjectsWriteFailures sweeps every write the mode
// makes: a derivation that failed to say what it found must not exit
// clean.
func TestDeriveVEXSubjectsWriteFailures(t *testing.T) {
	snap := vexSubjectsSnapshot(t)
	e := newDeriveTestEnv(t)
	clitest.WithScanner(e.Env, clitest.ScriptedScanner{Report: vexSubjectsScan})

	e.sweep(t, []string{
		"derive", "vex-subjects", "--org", "acme", "--policy", snap.policy,
		"--decision", snap.decision, "--snapshot", snap.dir,
	})
}
