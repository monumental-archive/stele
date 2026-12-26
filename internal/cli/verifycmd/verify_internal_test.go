// Internal tests for the verify verb's dispatch: the environment is
// scripted, so every guard and exit path is a table row. The real constructors are proven in their own packages
// and in shadow mode.

package verifycmd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/verify"
)

// vsaStatement passes every check the vsa mode makes when served by
// the scripted verifier below.
const vsaStatement = `{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"name": "app.tar.gz", "digest": {"sha256": "` + clitest.SubjectSHA + `"}}],
  "predicateType": "https://slsa.dev/verification_summary/v1",
  "predicate": {
    "verifier": {"id": "https://github.com/acme/canon/.github/workflows/verify-release.yml"},
    "resourceUri": "pkg:github/acme/widget@v1.2.3",
    "policy": {"uri": "https://github.com/acme/canon/tree/v1.0.0"},
    "verificationResult": "PASSED",
    "verifiedLevels": ["SLSA_BUILD_LEVEL_3"]
  }
}`

func TestVerifyVSAPasses(t *testing.T) {
	e := scriptedVerify(t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{})

	px := clitest.NewInputs(t)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"verify", "vsa",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.Subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	}, &stdout, &stderr)

	if code != command.ExitOK {
		t.Fatalf("Run = %d, stderr: %s", code, stderr.String())
	}

	if !strings.Contains(stdout.String(), "verdict verified") {
		t.Errorf("stdout = %q, want the verdict line", stdout.String())
	}
}

func TestVerifyRefusalExitsOne(t *testing.T) {
	e := scriptedVerify(
		t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{Err: errors.New("store torn")},
	)

	px := clitest.NewInputs(t)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"verify", "release",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.Subjects, "--sboms", px.Subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	}, &stdout, &stderr)

	if code != command.ExitRefused {
		t.Fatalf("Run = %d, want %d", code, command.ExitRefused)
	}

	if !strings.Contains(stderr.String(), "store torn") {
		t.Errorf("stderr = %q, want the refusal cause", stderr.String())
	}
}

func TestVerifyChainHistoryFailure(t *testing.T) {
	e := scriptedVerify(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})

	px := clitest.NewInputs(t)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"verify", "chain",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--git-dir", t.TempDir(),
	}, &stdout, &stderr)

	if code != command.ExitRefused || !strings.Contains(stderr.String(), "no history in this test") {
		t.Fatalf("Run = %d, stderr %q — want the history refusal", code, stderr.String())
	}
}

func TestVerifyUsageRefusals(t *testing.T) {
	e := scriptedVerify(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})

	px := clitest.NewInputs(t)

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no mode", []string{"verify"}, "a mode is required"},
		{"unknown mode", []string{"verify", "conjure"}, "unknown mode"},
		{"bad flag", []string{"verify", "chain", "--conjure"}, ""},
		{
			"repo not owner/repo",
			[]string{"verify", "chain", "--policy", px.Policy, "--trusted-root", px.Root, "--repo", "solo"},
			"owner/repo",
		},
		{
			"policy missing",
			[]string{"verify", "chain", "--repo", "acme/widget", "--trusted-root", px.Root},
			"--policy is required",
		},
		{
			"policy unreadable",
			[]string{"verify", "chain", "--repo", "acme/widget", "--policy", "/nonexistent", "--trusted-root", px.Root},
			"nonexistent",
		},
		{
			"policy invalid",
			[]string{"verify", "chain", "--repo", "acme/widget", "--policy", px.Root, "--trusted-root", px.Root},
			"policy",
		},
		{
			"two roots named at once",
			[]string{
				"verify", "chain", "--repo", "acme/widget", "--policy", px.Policy,
				"--trusted-root", px.Root, "--tuf-mirror", "https://tuf.acme.example",
			},
			"one root, named once",
		},
		{
			"trusted root unreadable",
			[]string{"verify", "chain", "--repo", "acme/widget", "--policy", px.Policy, "--trusted-root", "/nonexistent"},
			"nonexistent",
		},
		{
			"git dir missing",
			[]string{"verify", "chain", "--repo", "acme/widget", "--policy", px.Policy, "--trusted-root", px.Root},
			"--git-dir is required",
		},
		{
			"tag missing",
			[]string{
				"verify", "vsa", "--repo", "acme/widget",
				"--policy", px.Policy, "--trusted-root", px.Root,
			},
			"--tag is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			if code := e.run(t.Context(), tt.args, &stdout, &stderr); code != command.ExitUsage {
				t.Fatalf("Run = %d, want %d (stderr: %s)", code, command.ExitUsage, stderr.String())
			}

			if !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("stderr = %q, want it to name %q", stderr.String(), tt.want)
			}
		})
	}
}

// TestVerifyNamesARepository: an owner and a name, or no run.
func TestVerifyNamesARepository(t *testing.T) {
	t.Parallel()

	for _, repo := range []string{"", "/", "solo", "/widget", "acme/"} {
		got := newVerifyEnv(clitest.NewEnv(t)).ran(t, []string{"verify", "chain", "--repo", repo})
		if got.Code != command.ExitUsage || got.Stderr != "stele verify chain: --repo must be owner/repo\n" {
			t.Errorf("--repo %q ended %+v", repo, got)
		}
	}
}

func TestVerifyManifestRefusals(t *testing.T) {
	e := scriptedVerify(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})

	px := clitest.NewInputs(t)
	bad := filepath.Join(t.TempDir(), "bad.sha256")

	if err := os.WriteFile(bad, []byte("not a manifest line\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"verify", "vsa",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", bad,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	}, &stdout, &stderr)

	if code != command.ExitUsage || !strings.Contains(stderr.String(), "not a sha256sum record") {
		t.Fatalf("Run = %d, stderr %q — want the manifest refusal", code, stderr.String())
	}
}

func TestVerifyOutputFailures(t *testing.T) {
	passing := scriptedVerify(t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{})

	px := clitest.NewInputs(t)

	args := []string{
		"verify", "vsa",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.Subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	}

	t.Run("dead stdout during a passing run", func(t *testing.T) {
		var stderr bytes.Buffer

		if code := passing.run(t.Context(), args, clitest.FailWriter{}, &stderr); code != command.ExitIO {
			t.Fatalf("Run = %d, want %d", code, command.ExitIO)
		}
	})

	t.Run("dead stderr during a refusal", func(t *testing.T) {
		e := scriptedVerify(t, clitest.ScriptedBV{}, clitest.ScriptedStore{Err: errors.New("store torn")})

		var stdout bytes.Buffer

		if code := e.run(t.Context(), args, &stdout, clitest.FailWriter{}); code != command.ExitIO {
			t.Fatalf("Run = %d, want %d", code, command.ExitIO)
		}
	})

	t.Run("dead stderr on a usage error", func(t *testing.T) {
		if code := passing.run(
			t.Context(), []string{"verify"}, clitest.FailWriter{}, clitest.FailWriter{},
		); code != command.ExitIO {
			t.Fatalf("Run = %d, want %d", code, command.ExitIO)
		}

		if code := passing.run(
			t.Context(), []string{"verify", "conjure"}, clitest.FailWriter{}, clitest.FailWriter{},
		); code != command.ExitIO {
			t.Fatalf("Run = %d, want %d", code, command.ExitIO)
		}
	})
}

// TestVerifyVSAJSONPasses pins the --json contract on success: exit 0,
// stdout carries exactly one PASS document with the population and the
// levels fact, and the progress lines moved to stderr.
func TestVerifyVSAJSONPasses(t *testing.T) {
	e := scriptedVerify(t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{})

	px := clitest.NewInputs(t)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"verify", "vsa", "--json",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.Subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	}, &stdout, &stderr)

	if code != command.ExitOK {
		t.Fatalf("Run = %d, stderr: %s", code, stderr.String())
	}

	doc := clitest.DecodeReport(t, stdout.String())

	switch {
	case doc.Verdict == nil || *doc.Verdict != "PASS":
		t.Fatalf("verdict = %v, want PASS", doc.Verdict)
	case doc.Subject == nil || *doc.Subject != "acme/widget@v1.2.3":
		t.Fatalf("subject = %v", doc.Subject)
	case doc.Population == nil || doc.Population.Size == nil || *doc.Population.Size != 1:
		t.Fatalf("population = %+v", doc.Population)
	case len(doc.Facts) != 5 || doc.Facts[0].Name != "trustedRoot" || doc.Facts[1].Name != "trustedRootSha256":
		t.Fatalf("facts = %+v, want the trust material recorded beside the verdict", doc.Facts)
	case doc.Facts[2].Name != "verifiedLevels" || doc.Facts[2].Value != "SLSA_BUILD_LEVEL_3":
		t.Fatalf("facts = %+v", doc.Facts)
	case doc.Facts[3].Name != "coverage" || doc.Facts[3].Value != "listed" ||
		doc.Facts[4].Name != "subjects" || doc.Facts[4].Value != "given":
		t.Fatalf("facts = %+v, want how far the subjects reach and whose they are", doc.Facts)
	}

	if !strings.Contains(stderr.String(), "verdict verified") {
		t.Errorf("stderr = %q, want the progress line moved there", stderr.String())
	}
}

// TestVerifyJSONRefusal pins the --json contract on refusal: the exit
// code stays 1, and stdout still carries one document — a FAIL whose
// finding is the engine's message, over the declared population.
func TestVerifyJSONRefusal(t *testing.T) {
	e := scriptedVerify(
		t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{Err: errors.New("store torn")},
	)

	px := clitest.NewInputs(t)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"verify", "vsa", "--json",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.Subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	}, &stdout, &stderr)

	if code != command.ExitRefused {
		t.Fatalf("Run = %d, want %d; stderr: %s", code, command.ExitRefused, stderr.String())
	}

	doc := clitest.DecodeReport(t, stdout.String())

	switch {
	case doc.Verdict == nil || *doc.Verdict != "FAIL":
		t.Fatalf("verdict = %v, want FAIL", doc.Verdict)
	case len(doc.Findings) != 1 || doc.Findings[0].Assertion != "vsa":
		t.Fatalf("findings = %+v", doc.Findings)
	case !strings.Contains(doc.Findings[0].Detail, "store torn"):
		t.Fatalf("finding detail = %q, want the engine's message", doc.Findings[0].Detail)
	}
}

// TestVerifyJSONDeadStdout pins the stream contract under --json: a
// report that cannot be written is exit 3, never a silent success.
func TestVerifyJSONDeadStdout(t *testing.T) {
	e := scriptedVerify(t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{})

	px := clitest.NewInputs(t)

	var stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"verify", "vsa", "--json",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.Subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	}, clitest.FailWriter{}, &stderr)

	if code != command.ExitIO {
		t.Fatalf("Run = %d, want %d", code, command.ExitIO)
	}
}

// factOf is the value of one named fact of a report, "" when it has
// none.
func factOf(doc *clitest.Report, name string) string {
	for _, f := range doc.Facts {
		if f.Name == name {
			return f.Value
		}
	}

	return ""
}

// TestVerifyVSAReportsWhatTheVerdictAndItsEnrichmentName: every level the
// verdict claims, and, where the policy declares the obligation, the
// commit the enrichment claim names.
func TestVerifyVSAReportsWhatTheVerdictAndItsEnrichmentName(t *testing.T) {
	t.Parallel()

	const (
		claimType = "https://acme.example/attestations/build-enrichment/v1"
		lock      = "https://github.com/acme/canon/blob/abc/mise.lock"
	)

	verdict := strings.Replace(vsaStatement, `["SLSA_BUILD_LEVEL_3"]`, `["SLSA_BUILD_LEVEL_3", "ORG_BUILT"]`, 1)
	claim := `{
	  "_type": "https://in-toto.io/Statement/v1",
	  "subject": [{"name": "app.tar.gz", "digest": {"sha256": "` + clitest.SubjectSHA + `"}}],
	  "predicateType": "` + claimType + `",
	  "predicate": {
	    "resourceUri": "pkg:github/acme/widget@v1.2.3",
	    "sourceRevision": {"uri": "https://github.com/acme/widget", "digest": {"gitCommit": "` + clitest.ReleaseRev + `"}},
	    "policy": {"uri": "https://github.com/acme/canon/blob/abc/policy.json",
	      "digest": {"sha256": "` + clitest.SubjectSHA + `"}},
	    "resolvedDependencies": [{"name": "toolbelt-lock", "uri": "` + lock + `",
	      "digest": {"sha256": "` + clitest.SubjectSHA + `"}}]
	  }
	}`

	bv := clitest.TruthfulBV{
		Issuer: "https://token.actions.githubusercontent.com", ByRaw: map[string]*clitest.Prepared{},
	}

	var held []verify.StoredBundle

	for name, statement := range map[string]string{"verdict": verdict, "claim": claim} {
		raw := []byte(`{"prepared":"` + name + `"}`)
		held = append(held, verify.StoredBundle{URI: "https://store.example/" + name, Bundle: raw})
		bv.ByRaw[string(raw)] = &clitest.Prepared{
			Raw:       raw,
			SAN:       "https://github.com/acme/canon/.github/workflows/verify-release.yml@" + clitest.MachineryPin,
			Digests:   map[string]bool{clitest.SubjectSHA: true},
			Statement: []byte(statement), Extensions: certificate.Extensions{BuildSignerDigest: clitest.MachineryPin},
		}
	}

	px := clitest.NewInputs(t)
	policyPath := clitest.WritePolicy(t, strings.Replace(clitest.Policy, `"runnerEnvironments": ["github-hosted"]`,
		`"runnerEnvironments": ["github-hosted"], "enrichment": {"predicateType": "`+claimType+`",
		"required": ["toolbelt-lock"], "permitted": ["Cargo.lock"]}`, 1))

	got := scriptedVerify(t, bv, clitest.MapStore{clitest.SubjectSHA: held}).ran(t, []string{
		"verify", "vsa", "--json", "--policy", policyPath, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.Subjects,
		"--signer-digest", clitest.SignerPin, "--machinery-digest", clitest.MachineryPin,
	})
	if got.Code != command.ExitOK {
		t.Fatalf("the run ended %+v", got)
	}

	doc := clitest.DecodeReport(t, got.Stdout)
	if levels, rev := factOf(doc, "verifiedLevels"), factOf(doc, factSourceRevision); levels !=
		"ORG_BUILT SLSA_BUILD_LEVEL_3" || rev != clitest.ReleaseRev {
		t.Errorf("the report states levels %q at %q, want both levels at %s", levels, rev, clitest.ReleaseRev)
	}
}
