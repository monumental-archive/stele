// Internal tests for the assert verb's dispatch: the registry
// is a scripted fake, so every guard, exit path and the
// three-way verdict→exit mapping are table rows.

package assertcmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/chain/chaintest"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh/ghtest"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/trust"
)

const (
	assertDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	assertChild  = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

func cleanOCI() clitest.ScriptedOCI {
	return clitest.ScriptedOCI{
		IndexJSON: `{"mediaType": "application/vnd.oci.image.index.v1+json",
		  "annotations": {"rev": "abc"},
		  "manifests": [{"digest": "` + assertChild + `", "platform": {"os": "linux", "architecture": "amd64"}}]}`,
		Labels: map[string]string{"rev": "abc"},
	}
}

// handsFacts hands the command an image's coordinates and its facts, but
// for the variables named in unset.
func (e *assertEnv) handsFacts(facts string, unset ...string) {
	vars := map[string]string{"IMAGE": "ghcr.io/acme/widget", "DIGEST": assertDigest, "FACTS": facts}
	for _, name := range unset {
		delete(vars, name)
	}

	e.Getenv = func(name string) string { return vars[name] }
}

func TestAssertImageFactsExitCodes(t *testing.T) {
	tests := []struct {
		name  string
		reg   clitest.ScriptedOCI
		facts string
		want  int
		out   string
	}{
		{"equal facts pass", cleanOCI(), `{"rev": "abc"}`, command.ExitOK, "assert: PASS"},
		{"drifted facts fail", cleanOCI(), `{"rev": "zzz"}`, command.ExitRefused, "diverges"},
		{
			"a dead registry is blind, not a verdict",
			clitest.ScriptedOCI{IndexErr: errors.New("registry torn")},
			`{"rev": "abc"}`,
			command.ExitBlind, "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newAssertEnv(clitest.NewEnv(t))
			e.pulls(tt.reg)
			e.handsFacts(tt.facts)

			var stdout, stderr bytes.Buffer

			code := e.run(t.Context(), []string{"assert", "image-facts"}, &stdout, &stderr)
			if code != tt.want {
				t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s", code, tt.want, stdout.String(), stderr.String())
			}

			if tt.out != "" && !strings.Contains(stdout.String(), tt.out) {
				t.Fatalf("stdout = %q, want substring %q", stdout.String(), tt.out)
			}
		})
	}
}

// TestAssertImageFactsJSON pins the --json contract: one document on
// stdout in every outcome, including the blind one.
func TestAssertImageFactsJSON(t *testing.T) {
	t.Run("blind run still emits a CANNOT_JUDGE document", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.pulls(clitest.ScriptedOCI{IndexErr: errors.New("registry torn")})
		e.handsFacts(`{"rev": "abc"}`)

		var stdout, stderr bytes.Buffer

		if code := e.run(
			t.Context(), []string{"assert", "image-facts", "--json"}, &stdout, &stderr,
		); code != command.ExitBlind {
			t.Fatalf("Run = %d, want %d", code, command.ExitBlind)
		}

		doc := clitest.DecodeReport(t, stdout.String())
		if doc.Verdict == nil || *doc.Verdict != "CANNOT_JUDGE" {
			t.Fatalf("verdict = %v, want CANNOT_JUDGE", doc.Verdict)
		}

		if len(doc.Findings) != 1 || !strings.Contains(doc.Findings[0].Detail, "registry torn") {
			t.Fatalf("findings = %+v, want the registry error carried", doc.Findings)
		}
	})

	t.Run("passing run emits a PASS document", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.pulls(cleanOCI())
		e.handsFacts(`{"rev": "abc"}`)

		var stdout, stderr bytes.Buffer

		if code := e.run(t.Context(), []string{"assert", "image-facts", "--json"}, &stdout, &stderr); code != command.ExitOK {
			t.Fatalf("Run = %d, stderr: %s", code, stderr.String())
		}

		doc := clitest.DecodeReport(t, stdout.String())
		if doc.Verdict == nil || *doc.Verdict != "PASS" {
			t.Fatalf("verdict = %v, want PASS", doc.Verdict)
		}
	})
}

// evidenceSnapshot writes a replayable snapshot of one conforming
// release, plus the policy and debt files — the whole evidence walk
// end to end with no live API.
func evidenceSnapshot(t *testing.T) clitest.Snapshot {
	t.Helper()

	return clitest.EvidenceSnapshot(t, nil)
}

// TestAssertEvidenceSnapshotEndToEnd replays a captured snapshot
// through the whole verb: PASS as text and as a document.
func TestAssertEvidenceSnapshotEndToEnd(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	snap := evidenceSnapshot(t)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "evidence", "--org", "acme", "--policy", snap.Policy, "--snapshot", snap.Dir, "--json",
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}

	doc := clitest.DecodeReport(t, stdout.String())
	if doc.Verdict == nil || *doc.Verdict != "PASS" {
		t.Fatalf("verdict = %v, want PASS", doc.Verdict)
	}
}

// TestAssertPopulationReconciliation walks the declared roster
// through the whole verb, both ways round: a repository the listing
// shows that the roster does not account for, and a repository the
// roster names that the listing does not show. Either way the run has
// not learned its own population, so it seals CANNOT_JUDGE naming the
// repository — never a pass over a set nobody enumerated.
func TestAssertPopulationReconciliation(t *testing.T) {
	base := `{` + clitest.MinimalMembers + `, %s"evidence": {"sbomSuffix": ".spdx.json", ` +
		`"checksums": "checksums.txt", "umbrellaBundle": "attestations.intoto.jsonl", ` +
		`"manifestAsset": "evidence-manifest.json", ` +
		`"classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}}}`

	for _, tc := range []struct {
		name string
		pop  string
		want string
	}{
		{
			name: "a repository nobody declared",
			pop:  `"population": {"repositories": [{"repo": "other"}]}, `,
			want: "the listing shows widget",
		},
		{
			name: "a repository the listing does not show",
			pop:  `"population": {"repositories": [{"repo": "widget"}, {"repo": "ghost"}]}, `,
			want: "names ghost",
		},
		{
			name: "a roster that accounts for the listing exactly",
			pop:  `"population": {"repositories": [{"repo": "widget"}]}, `,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newAssertEnv(clitest.NewEnv(t))
			snap := evidenceSnapshot(t)

			if err := os.WriteFile(snap.Policy, fmt.Appendf(nil, base, tc.pop), 0o600); err != nil {
				t.Fatal(err)
			}

			var stdout, stderr bytes.Buffer

			code := e.run(t.Context(), []string{
				"assert", "evidence", "--org", "acme", "--policy", snap.Policy, "--snapshot", snap.Dir, "--json",
			}, &stdout, &stderr)

			doc := clitest.DecodeReport(t, stdout.String())

			if tc.want == "" {
				if code != command.ExitOK || doc.Verdict == nil || *doc.Verdict != "PASS" {
					t.Fatalf("Run = %d, verdict = %v, want a clean reconciled walk\nstderr: %s",
						code, doc.Verdict, stderr.String())
				}

				return
			}

			if code != command.ExitBlind || doc.Verdict == nil || *doc.Verdict != "CANNOT_JUDGE" {
				t.Fatalf("Run = %d, verdict = %v, want CANNOT_JUDGE", code, doc.Verdict)
			}

			if !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("stderr does not name the divergence %q:\n%s", tc.want, stderr.String())
			}
		})
	}
}

// blastFiles is a replayable org and the decisions made about it: the
// snapshot, its policy, and the VEX directory.
type blastFiles struct {
	clitest.Snapshot

	vex string
}

// blastSnapshot writes a replayable snapshot of one release carrying
// an attested SBOM, plus the blast-radius policy and a VEX directory
// deciding the one scripted finding.
func blastSnapshot(t *testing.T) blastFiles {
	t.Helper()

	dir := t.TempDir()
	sbom := `{"spdxVersion": "SPDX-2.3"}`
	digest := chain.SHA256Hex([]byte(sbom))
	listing := string(clitest.MustMarshal(t, ghtest.Listing([]string{"app.spdx.json"}, nil)))

	files := map[string]string{
		"snap/acme/repos.json":                                  `[{"name": "widget"}]`,
		"snap/acme/widget/tags.json":                            `["v1.0.0"]`,
		"snap/acme/widget/releases/v1.0.0/assets.json":          listing,
		"snap/acme/widget/releases/v1.0.0/assets/app.spdx.json": sbom,
		"snap/acme/widget/attestations/" + digest + ".json":     `[{"bundle": 1}]`,
		"policy.json": `{` + clitest.MinimalMembers + `, "evidence": {"sbomSuffix": ".spdx.json", ` +
			`"checksums": "checksums.txt", "umbrellaBundle": "attestations.intoto.jsonl", ` +
			`"manifestAsset": "evidence-manifest.json", ` +
			`"classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}}, ` +
			`"blastRadius": {"osEcosystems": ["debian"], ` +
			`"canary": {"repo": "widget", "tag": "v1.0.0", "advisory": "RUSTSEC-2021-0127"}}}`,
		"vex/decided.openvex.json": `{"timestamp": "2026-01-01T00:00:00Z",
	  "statements": [{"vulnerability": {"name": "RUSTSEC-2021-0127"}, ` +
			`"status": "not_affected",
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

	return blastFiles{
		Dir:    filepath.Join(dir, "snap"),
		Policy: filepath.Join(dir, "policy.json"),
		vex:    filepath.Join(dir, "vex"),
	}
}

func TestAssertBlastRadiusEndToEnd(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	blast := blastSnapshot(t)
	clitest.WithScanner(e.Env, clitest.ScriptedScanner{Report: `{"results": [{"packages": [{
	  "package": {"name": "serde_cbor", "version": "0.11.2", "ecosystem": "crates.io"},
	  "vulnerabilities": [{"id": "RUSTSEC-2021-0127", "affected": []}]}]}]}`})

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "blast-radius", "--org", "acme", "--policy", blast.Policy, "--vex", blast.vex,
		"--snapshot", blast.Dir, "--json",
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}

	doc := clitest.DecodeReport(t, stdout.String())
	if doc.Verdict == nil || *doc.Verdict != "PASS" {
		t.Fatalf("verdict = %v, want PASS", doc.Verdict)
	}
}

// TestAssertBlastRadiusDecisions: a decision that does not parse is no
// decision, and a directory that is not there decides nothing.
func TestAssertBlastRadiusDecisions(t *testing.T) {
	blast := blastSnapshot(t)

	t.Run("a malformed vex document refuses", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		bad := t.TempDir()
		if err := os.WriteFile(filepath.Join(bad, "x.openvex.json"), []byte("not json"), 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer

		code := e.run(t.Context(), []string{
			"assert", "blast-radius", "--org", "acme", "--policy", blast.Policy, "--vex", bad, "--snapshot", blast.Dir,
		}, &stdout, &stderr)
		if code != command.ExitUsage {
			t.Fatalf("Run = %d, want %d", code, command.ExitUsage)
		}
	})

	t.Run("an absent vex directory decides nothing and gates", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		clitest.WithScanner(e.Env, clitest.ScriptedScanner{Report: `{"results": [{"packages": [{
		  "package": {"name": "serde_cbor", "version": "0.11.2", "ecosystem": "crates.io"},
		  "vulnerabilities": [{"id": "RUSTSEC-2021-0127", "affected": []}]}]}]}`})

		var stdout, stderr bytes.Buffer

		code := e.run(t.Context(), []string{
			"assert", "blast-radius", "--org", "acme", "--policy", blast.Policy,
			"--vex", filepath.Join(t.TempDir(), "no-such-dir"), "--snapshot", blast.Dir,
		}, &stdout, &stderr)
		if code != command.ExitRefused {
			t.Fatalf("Run = %d, want %d — nothing decided must gate", code, command.ExitRefused)
		}
	})
}

// attestorBV scripts the cryptographic boundary.
type attestorBV struct {
	err     error
	payload string
	pin     string
}

func (b attestorBV) Attestation([]byte, trust.Identity, string) (*trust.Verified, error) {
	if b.err != nil {
		return nil, b.err
	}

	v := &trust.Verified{Payload: []byte(b.payload)}
	v.Extensions.BuildSignerDigest = b.pin

	return v, nil
}

// LoggedAt reads the verification's own observations; this fake
// scripts none, so a dated rule finds no logged instant.
func (attestorBV) LoggedAt(v *trust.Verified) (time.Time, error) { return v.LoggedAt() }

func (b attestorBV) Blob([]byte, trust.Identity, string) (*trust.Verified, error) {
	return nil, errUnusedSeam
}

var errUnusedSeam = errors.New("this seam is not exercised by the attestor tests")

func (b attestorBV) Peek([]byte) ([]byte, error) { return nil, errUnusedSeam }

const okStatement = `{"predicateType": "https://acme.example/approval/v1"}`

// storeSnapshot writes a snapshot plus a policy declaring the store
// halves, so the CLI's trusted-root and pin-file guards are reachable.
func storeSnapshot(t *testing.T) clitest.Snapshot {
	t.Helper()

	snap := evidenceSnapshot(t).Dir
	dir := filepath.Dir(snap)
	policy := filepath.Join(dir, "store-policy.json")

	content := `{"issuer": "https://token.actions.githubusercontent.com",
	  "trust": {"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}},
	  "evidence": {"sbomSuffix": ".spdx.json", "checksums": "checksums.txt",
	    "umbrellaBundle": "attestations.intoto.jsonl", "manifestAsset": "evidence-manifest.json",
	    "classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}},
	    "baseImages": {"scopes": [{"name": "org-pins", "mechanism": "pin-file",
	      "pinFile": "no-such-pins.toml", "attestorRepo": ".github",
	      "attestorIdentity": "https://github.com/acme/.github/.github/workflows/base-attest.yml@refs/heads/main",
	      "predicateType": "https://acme.example/approval/v1"}]}}}`

	if err := os.WriteFile(policy, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	return clitest.Snapshot{Dir: snap, Policy: policy}
}

// TestStoreHalvesDeclared: a scope or the continuous leg owes the walk
// a root; a section of upstream entries alone owes none, because the
// walk never reads them and they judge unsigned provenance.
func TestStoreHalvesDeclared(t *testing.T) {
	t.Parallel()

	load := func(evidence string) *assert.Policy {
		return auditPolicy(t, `{`+clitest.MinimalMembers+`,
		  "evidence": {"sbomSuffix": ".spdx.json", "checksums": "checksums.txt",
		    "umbrellaBundle": "attestations.intoto.jsonl", "manifestAsset": "evidence-manifest.json",
		    "classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}`+evidence+`}}`)
	}

	for name, bases := range map[string]*assert.BaseImagesPolicy{
		"alone": nil, "beside a scope": {Scopes: []assert.BaseImageScope{{}}},
	} {
		pol := load("")
		pol.Evidence.Continuous = &assert.ContinuousPolicy{}

		pol.Evidence.BaseImages = bases

		if !storeHalvesDeclared(pol) {
			t.Errorf("a continuous leg %s owes no root", name)
		}
	}

	if storeHalvesDeclared(load("")) {
		t.Fatal("a policy with no store half owes a root")
	}

	if storeHalvesDeclared(auditPolicy(t, `{`+clitest.MinimalMembers+`}`)) {
		t.Fatal("a policy with no evidence section owes a root")
	}

	upstream := load(`, "baseImages": {"upstream": [{"image": "docker.io/library/postgres",
	  "tagPattern": "^(?P<major>[0-9]+)-(?P<suite>[a-z]+)$",
	  "source": "https://github.com/docker-library/postgres.git", "path": "${major}/${suite}"}]}`)
	if storeHalvesDeclared(upstream) {
		t.Fatal("a section of upstream entries alone owes a root")
	}

	upstream.Evidence.BaseImages.Scopes = []assert.BaseImageScope{{}}
	if !storeHalvesDeclared(upstream) {
		t.Fatal("a declared scope owes no root")
	}
}

// TestAssertEvidenceStoreGuards pins the CLI contract for the store
// halves: a policy declaring them always resolves trust material —
// never a silent skip — and a declared pin file absent from the
// checkout is a usage refusal, because the likelier cause is the
// wrong working directory and proceeding would judge nothing while
// looking green.
func TestAssertEvidenceStoreGuards(t *testing.T) {
	snap := storeSnapshot(t)

	t.Run("declared halves resolve a root rather than skipping", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		var stdout, stderr bytes.Buffer

		code := e.run(t.Context(), []string{
			"assert", "evidence", "--org", "acme", "--policy", snap.Policy, "--snapshot", snap.Dir,
		}, &stdout, &stderr)
		if code != command.ExitUsage {
			t.Fatalf("Run = %d, want %d", code, command.ExitUsage)
		}

		// Naming no local document takes the TUF origin, which the
		// package fence refuses. What this pins is that the halves
		// went looking for trust material at all.
		if !strings.Contains(stderr.String(), "tuf ") {
			t.Fatalf("stderr = %q, want the run to have resolved a root", stderr.String())
		}
	})

	t.Run("an unreadable trusted root refuses", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		var stdout, stderr bytes.Buffer

		code := e.run(t.Context(), []string{
			"assert", "evidence", "--org", "acme", "--policy", snap.Policy, "--snapshot", snap.Dir,
			"--trusted-root", "/no/such/root.json",
		}, &stdout, &stderr)
		if code != command.ExitUsage {
			t.Fatalf("Run = %d, want %d", code, command.ExitUsage)
		}
	})

	t.Run("a declared pin file absent from the checkout refuses by name", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.pulls(cleanOCI())

		root := filepath.Join(t.TempDir(), "root.json")
		if err := os.WriteFile(root, []byte(`{"any": "bytes — the seam swallows them"}`), 0o600); err != nil {
			t.Fatal(err)
		}

		e.proves(attestorBV{payload: okStatement})

		var stdout, stderr bytes.Buffer

		code := e.run(t.Context(), []string{
			"assert", "evidence", "--org", "acme", "--policy", snap.Policy, "--snapshot", snap.Dir,
			"--trusted-root", root, "--json",
		}, &stdout, &stderr)
		if code != command.ExitUsage {
			t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s", code, command.ExitUsage, stdout.String(), stderr.String())
		}

		if !strings.Contains(stderr.String(), "no-such-pins.toml") {
			t.Fatalf("stderr = %q, want the refusal to name the declared pin file", stderr.String())
		}
	})

	t.Run("an unknown depth refuses by name", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		var stdout, stderr bytes.Buffer

		code := e.run(t.Context(), []string{
			"assert", "evidence", "--org", "acme", "--policy", snap.Policy, "--snapshot", snap.Dir,
			"--trusted-root", "/no/such/root.json", "--depth", "bottomless",
		}, &stdout, &stderr)
		if code != command.ExitUsage || !strings.Contains(stderr.String(), "bottomless") {
			t.Fatalf("Run = %d, stderr = %q — want the depth refusal", code, stderr.String())
		}
	})

	t.Run("a root plus a present pin file walks clean", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		e.pulls(cleanOCI())

		dir := t.TempDir()

		root := filepath.Join(dir, "root.json")
		if err := os.WriteFile(root, []byte(`{"any": "bytes — the seam swallows them"}`), 0o600); err != nil {
			t.Fatal(err)
		}

		pins := filepath.Join(dir, "pins.toml")
		baseHex := strings.Repeat("8", 64)
		pinLine := `images = ["docker.io/library/debian:trixie@sha256:` + baseHex + `"]`

		if err := os.WriteFile(pins, []byte(pinLine), 0o600); err != nil {
			t.Fatal(err)
		}

		// The snapshot's store must hold a bundle for the pin — the
		// scripted verifier accepts any bytes it is handed.
		attDir := filepath.Join(snap.Dir, "acme", ".github", "attestations")
		if err := os.MkdirAll(attDir, 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(attDir, baseHex+".json"), []byte(`[{"bundle": true}]`), 0o600); err != nil {
			t.Fatal(err)
		}

		e.proves(attestorBV{payload: okStatement})

		var stdout, stderr bytes.Buffer

		code := e.run(t.Context(), []string{
			"assert", "evidence", "--org", "acme", "--policy", snap.Policy, "--snapshot", snap.Dir,
			"--trusted-root", root, "--base-pins", "org-pins=" + pins, "--json",
		}, &stdout, &stderr)
		if code != command.ExitOK {
			t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
		}
	})
}

// tagsWorld builds the tag-audit world as a real repository the run
// fetches (stele#384): one annotated, signed tag on a linked revision,
// with the chain genesis one commit earlier. It returns the policy.
func tagsWorld(t *testing.T, e *assertEnv) string {
	t.Helper()

	r := gittest.New(t)
	genesis := r.Commit("feat: the genesis")
	target := r.Commit("feat: the release")

	founding := chaintest.Link(chaintest.Founding)
	r.Note("refs/notes/commits", genesis, founding)
	r.Note("refs/notes/commits", target, chaintest.Link(chaintest.Following(genesis, founding)))
	r.Annotated("v1.0.0", target, "release-mint[bot]", true)

	e.fetches(t, map[string]*gittest.Repo{"acme/widget": r})

	return tagsPolicy(t)
}

// tagsPolicy writes the tag-audit policy: the test document, which
// protects main, declaring the tag obligation.
func tagsPolicy(t *testing.T, unsigned ...string) string {
	t.Helper()

	return clitest.WritePolicy(t, clitest.WithSections(t, clitest.Policy,
		`"tags": {"tagPattern": "^v[0-9]", "taggerName": "release-mint[bot]", `+
			`"identityPattern": "^https://github\\.com/acme/", "proofFloor": {"floor": "certificate-transparency"}, `+
			`"unsigned": `+string(clitest.MustMarshal(t, append([]string{}, unsigned...)))+`}`))
}

// scriptedTagVerifier accepts every signature — the trust boundary is
// proven in internal/trust; the cli layer under test only routes.
type scriptedTagVerifier struct{ err error }

func (s scriptedTagVerifier) Verify(_ context.Context, _, _ []byte, _ string) (assert.TagProof, error) {
	return assert.TagProof{
		SAN:      "https://github.com/acme/widget/x",
		Depth:    "certificate-transparency",
		Observed: "2026-08-19T13:49:19Z (certificate-transparency test-log)",
	}, s.err
}

func TestAssertTagsEndToEnd(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	policy := tagsWorld(t, e)
	e.provesTags(scriptedTagVerifier{})

	root := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(root, []byte(`{"seam": "swallows this"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "tags", "--repo", "acme/widget", "--policy", policy, "--trusted-root", root,
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}

	if !strings.Contains(stdout.String(), "PASS") {
		t.Errorf("stdout = %q, want the PASS verdict", stdout.String())
	}
}

// TestAssertTagsWithoutASourceSection: tags are signed and no branch is
// protected, so there is no ledger to fetch and no link to witness. The
// signature is judged and the link is excused, naming why.
func TestAssertTagsWithoutASourceSection(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	policy := clitest.WithoutSection(t, tagsWorld(t, e), "source")
	e.provesTags(scriptedTagVerifier{})

	root := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(root, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "tags", "--repo", "acme/widget", "--policy", policy, "--trusted-root", root,
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}

	for _, want := range []string{
		"assert: tags: widget@v1.0.0 signature certificate-transparency",
		"widget@v1.0.0: tag:link unjudgeable — the ledger founds no chain",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("the run does not say %q:\n%s", want, stdout.String())
		}
	}
}

func TestAssertTagsRefusingSignature(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	policy := tagsWorld(t, e)
	e.provesTags(scriptedTagVerifier{err: errors.New("chains to no trusted authority")})

	root := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(root, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"assert", "tags", "--repo", "acme/widget", "--policy", policy, "--trusted-root", root,
	}, &stdout, &stderr)
	if code != command.ExitRefused {
		t.Fatalf("Run = %d, want %d\nstdout: %s", code, command.ExitRefused, stdout.String())
	}
}

// TestLoadTagTrust exercises the real trust binding over the seed
// trusted root: the verifier is bound to the declared identity, and a
// malformed identity pattern or root refuses at build.
func TestLoadTagTrust(t *testing.T) {
	t.Parallel()

	const issuer = "https://token.example.com"

	rootJSON := []byte(clitest.MustRead(t, "../../trust/testdata/trusted-root-seed.json"))

	tv, err := loadTagTrust(rootJSON, "^https://github\\.com/acme/", issuer)
	if err != nil || tv.id.Issuer != issuer {
		t.Fatalf("loadTagTrust = %+v, %v, want the declared identity", tv, err)
	}

	proof, err := tv.Verify(t.Context(), []byte("payload"), []byte("junk"), "certificate-transparency")
	if err == nil || !strings.HasPrefix(err.Error(), "trust: ") || proof != (assert.TagProof{}) {
		t.Errorf("a junk signature: %+v, %v, want no proof and why", proof, err)
	}

	if _, berr := loadTagTrust(rootJSON, "(", issuer); berr == nil {
		t.Error("a malformed identity pattern built a verifier")
	}

	if _, rerr := loadTagTrust([]byte("junk"), ".*", issuer); rerr == nil {
		t.Error("a junk trusted root built a verifier")
	}
}

// provenTag proves every signature, at the floor it is asked for.
type provenTag struct{}

func (provenTag) VerifyTag(
	_ context.Context, _, _ []byte, _ trust.TagIdentity, floor trust.TagFloor,
) (*trust.TagVerdict, error) {
	return &trust.TagVerdict{SAN: "minter", Depth: floor, Observed: make([]trust.ObservedInstant, 2)}, nil
}

// TestTagTrustProof: what the trust package proved of a tag is what the
// walk is told of it, every observer named.
func TestTagTrustProof(t *testing.T) {
	t.Parallel()

	got, err := tagTrust{v: provenTag{}}.Verify(t.Context(), nil, nil, "observer-timestamp")
	each := trust.ObservedInstant{}.String()
	want := assert.TagProof{SAN: "minter", Depth: "observer-timestamp", Observed: each + ", " + each}

	if err != nil || got != want {
		t.Errorf("Verify = %+v, %v, want %+v", got, err, want)
	}
}

func TestAssertTagsJSONAndWalkFailure(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	policy := tagsWorld(t, e)
	e.provesTags(scriptedTagVerifier{})

	root := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(root, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("json emits one PASS document", func(t *testing.T) {
		var stdout, stderr bytes.Buffer

		code := e.run(t.Context(), []string{
			"assert", "tags", "--repo", "acme/widget", "--policy", policy, "--trusted-root", root, "--json",
		}, &stdout, &stderr)
		if code != command.ExitOK {
			t.Fatalf("Run = %d, stderr: %s", code, stderr.String())
		}

		doc := clitest.DecodeReport(t, stdout.String())
		if doc.Verdict == nil || *doc.Verdict != "PASS" {
			t.Fatalf("verdict = %v, want PASS", doc.Verdict)
		}
	})

	t.Run("a torn walk seals CANNOT_JUDGE", func(t *testing.T) {
		var stdout, stderr bytes.Buffer

		// A repository whose history is not there to fetch: the walk
		// could not see it, which says nothing about its tags.
		code := e.run(t.Context(), []string{
			"assert", "tags", "--repo", "acme/gone", "--policy", policy, "--trusted-root", root,
		}, &stdout, &stderr)
		if code != command.ExitBlind {
			t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s",
				code, command.ExitBlind, stdout.String(), stderr.String())
		}
	})
}
