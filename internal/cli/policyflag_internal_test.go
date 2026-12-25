// The --policy flag's own guards, and the fixtures every policy-reading
// test composes its document from.

package cli

import (
	"bytes"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policyfile"
)

// minimalMembers is what every policy document declares before the
// section a test is about.
const minimalMembers = `"schema": 11,
  "issuer": "https://token.example.com",
  "trust": {"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}}`

// policyObject reads one policy document as its top-level members.
func policyObject(t *testing.T, doc string) map[string]any {
	t.Helper()

	v, err := jsonx.Value([]byte(doc))
	if err != nil {
		t.Fatalf("the policy fixture is not JSON: %v\n%s", err, doc)
	}

	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("the policy fixture is not an object: %s", doc)
	}

	return m
}

// withSections is the base document declaring the given sections too: a
// member list, written as a document writes it.
func withSections(t *testing.T, base, members string) string {
	t.Helper()

	m := policyObject(t, base)
	added := policyObject(t, "{"+members+"}")

	for section := range added {
		if _, taken := m[section]; taken {
			t.Fatalf("the base policy already declares %s — a section is stated once", section)
		}
	}

	maps.Copy(m, added)

	return string(mustMarshal(t, m))
}

// withoutSection is the document declaring everything but one section,
// written where a run reads it.
func withoutSection(t *testing.T, path, section string) string {
	t.Helper()

	m := policyObject(t, mustRead(t, path))
	if _, declared := m[section]; !declared {
		t.Fatalf("the policy fixture declares no %s to remove", section)
	}

	delete(m, section)

	return writePolicy(t, string(mustMarshal(t, m)))
}

// auditPolicy loads a document through the one loader and hands back
// the sections the audits read.
func auditPolicy(t *testing.T, doc string) *assert.Policy {
	t.Helper()

	d, err := policyfile.Load([]byte(doc))
	if err != nil {
		t.Fatalf("the policy fixture does not load: %v", err)
	}

	return d.Assert()
}

// policyModes is every mode that reads the policy document.
func policyModes() [][]string {
	return [][]string{
		{verbVerify, modeRelease},
		{verbVerify, modeVSA},
		{verbVerify, modeSourceVSA},
		{verbVerify, modeChain},
		{verbVerify, modeRepro},
		{verbVerify, modeBase},
		{verbVerify, modePolicy},
		{verbEmit, emitChain},
		{verbEmit, emitChainAppend},
		{verbEmit, emitVSA},
		{verbEmit, emitSourceVSA},
		{verbEmit, emitManifest},
		{verbEmit, emitEnrichment},
		{verbEmit, emitDecision},
		{verbAssert, targetEvidence},
		{verbAssert, targetBlastRadius},
		{verbAssert, targetTags},
		{verbAssert, targetChains},
		{verbAssert, targetPlans},
		{verbAssert, targetPermissions},
		{verbAssert, targetSignerCertificates},
		{verbAssert, targetPublished},
		{verbDerive, deriveClaims},
		{verbDerive, deriveSignerDigest},
		{verbDerive, deriveClasses},
		{verbDerive, deriveSubjects},
		{verbDerive, derivePopulation},
		{verbDerive, deriveInventories},
		{verbDerive, deriveInventoryPlan},
		{verbDerive, deriveVEX},
		{verbDerive, deriveVEXSubjects},
		{verbLevel, "build"},
		{verbLevel},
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
		if code := runIn(t, newTestEnv(t), args, &stdout, &stderr); code == exitOK {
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

// TestVerbsRefuseAnUndeclaredSection: loading is by declared obligation,
// so the smallest document loads everywhere, and each verb refuses, by
// name, the section it needs and the policy does not declare. One row
// per verb and section; none may panic, pass, or judge without it.
func TestVerbsRefuseAnUndeclaredSection(t *testing.T) {
	e := scriptedEnv(t, scriptedBV{}, scriptedStore{})

	dir := t.TempDir()
	smallest := writePolicy(t, "{"+minimalMembers+"}")
	root := stageFile(t, filepath.Join(dir, "root.json"), `{}`)
	lines := stageFile(t, filepath.Join(dir, "lines"), subjectSHA+"  app.tar.gz\n")
	links := filepath.Dir(stageFile(t, filepath.Join(dir, "links", "x"), ""))
	pin := strings.Repeat("a", 40)
	repo := []string{"--repo", "acme/widget"}
	trusted := append([]string{"--trusted-root", root}, repo...)
	release := append([]string{"--tag", "v1.0.0", "--machinery-digest", pin}, trusted...)
	emitted := append([]string{"--policy-uri", "https://policy.example"}, release...)

	for _, tt := range []struct {
		mode []string
		args []string
		want string
	}{
		{
			[]string{verbVerify, modeRelease},
			append([]string{"--subjects", lines, "--sboms", lines, "--signer-digest", pin}, release...),
			"the policy declares no build section",
		},
		{
			[]string{verbVerify, modeVSA},
			append([]string{"--subjects", lines, "--signer-digest", pin}, release...),
			"the policy declares no trust.verdict",
		},
		{
			[]string{verbVerify, modeSourceVSA},
			append([]string{"--git-dir", dir}, release...),
			"the policy declares no evidence.sourceVerdictBundle",
		},
		{
			[]string{verbVerify, modeChain},
			append([]string{"--git-dir", dir}, trusted...),
			"the policy declares no source section",
		},
		{
			[]string{verbVerify, modeRepro},
			append([]string{"--tag", "v1.0.0", "--released", lines, "--rebuilt", lines}, repo...),
			"the policy declares no evidence section",
		},
		{[]string{verbVerify, modeBase}, []string{"--ref", "x"}, "declares no evidence.baseImages section"},
		{
			[]string{verbEmit, emitChain},
			append([]string{"--git-dir", dir}, trusted...),
			"the policy declares no source section",
		},
		{
			[]string{verbEmit, emitChainAppend},
			append([]string{"--git-dir", dir, "--links", links}, trusted...),
			"the policy declares no source section",
		},
		{
			[]string{verbEmit, emitVSA},
			append([]string{"--subjects", lines, "--sboms", lines, "--signer-digest", pin}, emitted...),
			"the policy declares no build section",
		},
		{
			[]string{verbEmit, emitSourceVSA},
			append([]string{"--git-dir", dir, "--out", dir + "/o"}, emitted...),
			"the policy declares no source section",
		},
		{
			[]string{verbEmit, emitEnrichment},
			append([]string{
				"--tag", "v1.0.0", "--machinery-digest", pin, "--source-revision", pin, "--policy-repo", "acme/canon",
				"--policy-tree", filepath.Dir(smallest),
			}, repo...),
			"the policy declares no build section",
		},
		{
			[]string{verbEmit, emitDecision},
			[]string{
				"--tag", "v1.0.0", "--classes", "a", "--proof", "gate=success", "--covered", dir,
				"--predicate-out", dir + "/p", "--subjects-out", dir + "/s",
			},
			"the policy declares no trust.decision",
		},
		{[]string{verbAssert, targetEvidence}, repo, "the policy declares no evidence section"},
		{
			[]string{verbAssert, targetPlans},
			[]string{"--classes", "a", "--machinery-version", "1.0.0"},
			"the policy declares no evidence section",
		},
		{
			[]string{verbAssert, targetBlastRadius},
			append([]string{"--vex", dir}, repo...),
			"the policy declares no blastRadius section",
		},
		{[]string{verbAssert, targetTags}, trusted, "the policy declares no tags section"},
		{[]string{verbAssert, targetChains}, trusted, "the policy declares no chains section"},
		{[]string{verbAssert, targetPermissions}, nil, "the policy declares no permissions section"},
		{
			[]string{verbAssert, targetSignerCertificates},
			append([]string{"--checkpoint", dir + "/cp"}, trusted...),
			"the policy declares no signerCertificates section",
		},
		{
			[]string{verbAssert, targetPublished},
			append([]string{"--subjects", lines}, repo...),
			"the policy declares no published section",
		},
		{
			[]string{verbDerive, deriveClaims},
			append([]string{"--branch", "main", "--canon-root", dir, "--canon-digest", pin}, repo...),
			"the policy declares no source.claims table",
		},
		{[]string{verbDerive, deriveClasses}, []string{"--classes", "a"}, "the policy declares no evidence section"},
		{
			[]string{verbDerive, deriveSubjects},
			[]string{"--class", "a", "--expected", lines, "--dir", dir},
			"the policy declares no evidence section",
		},
		{
			[]string{verbDerive, deriveInventoryPlan},
			[]string{"--class", "a"},
			"the policy declares no evidence section",
		},
		{
			[]string{verbDerive, deriveInventories},
			append([]string{
				"--classes", "a", "--version", "1.0.0", "--created", "2026-01-01T00:00:00Z", "--out-dir", dir,
			}, repo...),
			"the policy declares no evidence section",
		},
		{
			[]string{verbDerive, deriveVEX},
			[]string{"--subjects", "p=i", "--vex", dir, "--id", "i", "--released", "2026-01-01T00:00:00Z"},
			"declares no blastRadius section",
		},
		{
			[]string{verbDerive, deriveVEXSubjects},
			append([]string{"--decision", lines}, repo...),
			"declares no blastRadius section",
		},
	} {
		t.Run(strings.Join(tt.mode, " "), func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			args := append(append(slices.Clone(tt.mode), "--policy", smallest), tt.args...)

			code := runIn(t, e, args, &stdout, &stderr)
			if code == exitOK || !strings.Contains(stderr.String(), tt.want) {
				t.Fatalf("Run = %d, stdout %q, stderr %q — want a refusal saying %q",
					code, stdout.String(), stderr.String(), tt.want)
			}
		})
	}
}

// TestPolicyFlagLoad: the one read. A file that will not read names the
// flag that named it, and one that will not load names the path beside
// the loader's own words.
func TestPolicyFlagLoad(t *testing.T) {
	t.Parallel()

	missing := filepath.Join(t.TempDir(), "policy.json")
	malformed := writePolicy(t, `{"issuer": "https://token.example.com"}`)
	smallest := "{" + minimalMembers + "}"
	good := writePolicy(t, smallest)

	for _, tt := range []struct{ name, path, want string }{
		{"a missing file", missing, "reading the policy (--policy): open " + missing + ": no such file or directory"},
		{"a document that does not load", malformed, malformed + ": policy: jsonx: schema is absent"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			d, err := (&policyFlag{path: tt.path}).load()
			if d != nil || err == nil || err.Error() != tt.want {
				t.Fatalf("load = %v, %v; want %q", d, err, tt.want)
			}
		})
	}

	d, err := (&policyFlag{path: good}).load()
	if err != nil {
		t.Fatalf("load = %v", err)
	}

	if *d.Issuer != "https://token.example.com" {
		t.Errorf("issuer = %q", *d.Issuer)
	}

	raw, err := (&policyFlag{path: good}).read()
	if err != nil {
		t.Fatalf("read = %v", err)
	}

	if string(raw) != smallest {
		t.Errorf("read = %q, want the document as written: %q", raw, smallest)
	}
}
