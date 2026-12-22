// Internal tests for the assert verb's dispatch: the registry
// is a scripted fake, so every guard, exit path and the
// three-way verdict→exit mapping are table rows.

package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/chain/chaintest"
	"github.com/monumental-archive/stele/internal/evidence"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
	"github.com/monumental-archive/stele/internal/workflow"
)

const (
	assertDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	assertChild  = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

// scriptedOCI serves one index and one label map for every read.
type scriptedOCI struct {
	index      string
	indexErr   error
	labels     map[string]string
	resolved   string
	resolveErr error
}

func (s scriptedOCI) Resolve(_ context.Context, _, _ string) (string, error) {
	if s.resolveErr != nil {
		return "", s.resolveErr
	}

	return s.resolved, nil
}

func (s scriptedOCI) Index(_ context.Context, _, _ string) ([]byte, error) {
	if s.indexErr != nil {
		return nil, s.indexErr
	}

	return []byte(s.index), nil
}

func (s scriptedOCI) ConfigLabels(_ context.Context, _, _ string) (map[string]string, error) {
	return s.labels, nil
}

func cleanOCI() scriptedOCI {
	return scriptedOCI{
		index: `{"mediaType": "application/vnd.oci.image.index.v1+json",
		  "annotations": {"rev": "abc"},
		  "manifests": [{"digest": "` + assertChild + `", "platform": {"os": "linux", "architecture": "amd64"}}]}`,
		labels: map[string]string{"rev": "abc"},
	}
}

func setImageFactsEnv(t *testing.T, facts string) {
	t.Helper()
	t.Setenv("IMAGE", "ghcr.io/acme/widget")
	t.Setenv("DIGEST", assertDigest)
	t.Setenv("FACTS", facts)
}

func TestAssertImageFactsExitCodes(t *testing.T) {
	tests := []struct {
		name  string
		reg   scriptedOCI
		facts string
		want  int
		out   string
	}{
		{"equal facts pass", cleanOCI(), `{"rev": "abc"}`, exitOK, "assert: PASS"},
		{"drifted facts fail", cleanOCI(), `{"rev": "zzz"}`, exitRefused, "diverges"},
		{
			"a dead registry is blind, not a verdict",
			scriptedOCI{indexErr: errors.New("registry torn")},
			`{"rev": "abc"}`,
			exitBlind, "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.pulls(tt.reg)
			setImageFactsEnv(t, tt.facts)

			var stdout, stderr bytes.Buffer

			code := runIn(t, e, []string{"assert", "image-facts"}, &stdout, &stderr)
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
		e := newTestEnv(t)
		e.pulls(scriptedOCI{indexErr: errors.New("registry torn")})
		setImageFactsEnv(t, `{"rev": "abc"}`)

		var stdout, stderr bytes.Buffer

		if code := runIn(t, e, []string{"assert", "image-facts", "--json"}, &stdout, &stderr); code != exitBlind {
			t.Fatalf("Run = %d, want %d", code, exitBlind)
		}

		doc := decodeReport(t, &stdout)
		if doc.Verdict == nil || *doc.Verdict != "CANNOT_JUDGE" {
			t.Fatalf("verdict = %v, want CANNOT_JUDGE", doc.Verdict)
		}

		if len(doc.Findings) != 1 || !strings.Contains(doc.Findings[0].Detail, "registry torn") {
			t.Fatalf("findings = %+v, want the registry error carried", doc.Findings)
		}
	})

	t.Run("passing run emits a PASS document", func(t *testing.T) {
		e := newTestEnv(t)
		e.pulls(cleanOCI())
		setImageFactsEnv(t, `{"rev": "abc"}`)

		var stdout, stderr bytes.Buffer

		if code := runIn(t, e, []string{"assert", "image-facts", "--json"}, &stdout, &stderr); code != exitOK {
			t.Fatalf("Run = %d, stderr: %s", code, stderr.String())
		}

		doc := decodeReport(t, &stdout)
		if doc.Verdict == nil || *doc.Verdict != "PASS" {
			t.Fatalf("verdict = %v, want PASS", doc.Verdict)
		}
	})
}

func TestAssertUsageRefusals(t *testing.T) {
	rows := [][]string{
		{"assert"},
		{"assert", "conjure"},
		{"assert", "image-facts", "--no-such-flag"},
	}

	for _, args := range rows {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			e := newTestEnv(t)
			var stdout, stderr bytes.Buffer

			if code := runIn(t, e, args, &stdout, &stderr); code != exitUsage {
				t.Fatalf("Run = %d, want %d", code, exitUsage)
			}
		})
	}

	t.Run("each missing env input refuses by name", func(t *testing.T) {
		e := newTestEnv(t)
		e.pulls(cleanOCI())

		for _, unset := range []string{"IMAGE", "DIGEST", "FACTS"} {
			setImageFactsEnv(t, `{"rev": "abc"}`)
			t.Setenv(unset, "")

			var stdout, stderr bytes.Buffer

			if code := runIn(t, e, []string{"assert", "image-facts"}, &stdout, &stderr); code != exitUsage {
				t.Fatalf("unset %s: Run = %d, want %d", unset, code, exitUsage)
			}

			if !strings.Contains(stderr.String(), unset+" must be set") {
				t.Fatalf("unset %s: stderr = %q, want the name", unset, stderr.String())
			}
		}
	})

	t.Run("the first of several missing is the one named", func(t *testing.T) {
		for _, name := range []string{"IMAGE", "DIGEST", "FACTS"} {
			t.Setenv(name, "")
		}

		var stdout, stderr bytes.Buffer

		code := runIn(t, newTestEnv(t), []string{"assert", "image-facts"}, &stdout, &stderr)
		if want := "stele assert image-facts: IMAGE must be set\n"; code != exitUsage || stderr.String() != want {
			t.Fatalf("Run = %d, stderr %q, want %d and %q", code, stderr.String(), exitUsage, want)
		}
	})
}

// TestAssertOutputFailures pins the stream contract for the verb.
func TestAssertOutputFailures(t *testing.T) {
	t.Run("dead stdout during a passing run", func(t *testing.T) {
		e := newTestEnv(t)
		e.pulls(cleanOCI())
		setImageFactsEnv(t, `{"rev": "abc"}`)

		var stderr bytes.Buffer

		if code := runIn(t, e, []string{"assert", "image-facts"}, failWriterI{}, &stderr); code != exitIO {
			t.Fatalf("Run = %d, want %d", code, exitIO)
		}
	})

	t.Run("dead stdout during a --json run", func(t *testing.T) {
		e := newTestEnv(t)
		e.pulls(cleanOCI())
		setImageFactsEnv(t, `{"rev": "abc"}`)

		var stderr bytes.Buffer

		if code := runIn(t, e, []string{"assert", "image-facts", "--json"}, failWriterI{}, &stderr); code != exitIO {
			t.Fatalf("Run = %d, want %d", code, exitIO)
		}
	})

	t.Run("dead stderr on a usage error", func(t *testing.T) {
		e := newTestEnv(t)
		if code := runIn(t, e, []string{"assert"}, failWriterI{}, failWriterI{}); code != exitIO {
			t.Fatalf("Run = %d, want %d", code, exitIO)
		}
	})
}

// snapshotFiles is a replayable org on disk: the snapshot directory, and
// the policy to judge it by.
type snapshotFiles struct {
	dir, policy string
}

// evidenceSnapshot writes a replayable snapshot of one conforming
// release, plus the policy and debt files — the whole evidence walk
// end to end with no live API.
func evidenceSnapshot(t *testing.T) snapshotFiles {
	t.Helper()

	return evidenceSnapshotWith(t, nil)
}

// evidenceSnapshotWith stages the same world, letting a caller rewrite
// the fixture files BEFORE they are written. A variant is built, never
// patched afterwards: a fixture read back and rewritten is a second
// derivation of the same document, and the two drift.
func evidenceSnapshotWith(t *testing.T, rewrite func(files map[string]string)) snapshotFiles {
	t.Helper()

	dir := t.TempDir()
	digest := strings.Repeat("5", 64)
	stmt := `{"_type": "https://in-toto.io/Statement/v1",` +
		`"subject": [{"name": "app", "digest": {"sha256": "` + digest + `"}}],` +
		`"predicateType": "https://slsa.dev/verification_summary/v1", "predicate": {}}`
	bundle := `{"dsseEnvelope": {"payload": "` + base64.StdEncoding.EncodeToString([]byte(stmt)) + `"}}`

	files := map[string]string{
		"snap/acme/repos.json":       `[{"name": "widget"}]`,
		"snap/acme/widget/tags.json": `["v1.0.0"]`,
		"snap/acme/widget/releases/v1.0.0/assets.json": `["evidence-manifest.json", "app.spdx.json", ` +
			`"checksums.txt", "attestations-image.intoto.jsonl"]`,
		"snap/acme/widget/releases/v1.0.0/assets/evidence-manifest.json": `{"schema": ` +
			strconv.Itoa(evidence.Schema) + `, "classes": ["oci-image"], "storeVsa": true, ` +
			`"machineryVersion": "9.9.9", "entries": [` +
			`{"name": "app.tar.gz", "sha256": "` + digest + `", "type": "build-subject", ` +
			`"class": "oci-image", "target": "linux-amd64"}]}`,
		"snap/acme/widget/releases/v1.0.0/assets/attestations-image.intoto.jsonl": bundle,
		"snap/acme/widget/attestations/" + digest + ".json":                       `[` + bundle + `]`,
		"policy.json": `{` + minimalMembers + `, "evidence": {"sbomSuffix": ".spdx.json", ` +
			`"checksums": "checksums.txt", "umbrellaBundle": "attestations.intoto.jsonl", ` +
			`"manifestAsset": "evidence-manifest.json", ` +
			`"publish": {"stubPath": ".github/workflows/publish.yml", "stubUses": "acme/canon/"}, ` +
			`"classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}}}`,
	}

	if rewrite != nil {
		rewrite(files)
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

	return snapshotFiles{dir: filepath.Join(dir, "snap"), policy: filepath.Join(dir, "policy.json")}
}

// TestAssertEvidenceSnapshotEndToEnd replays a captured snapshot
// through the whole verb: PASS as text and as a document.
func TestAssertEvidenceSnapshotEndToEnd(t *testing.T) {
	e := newTestEnv(t)
	snap := evidenceSnapshot(t)

	var stdout, stderr bytes.Buffer

	code := runIn(t, e, []string{
		"assert", "evidence", "--org", "acme", "--policy", snap.policy, "--snapshot", snap.dir, "--json",
	}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}

	doc := decodeReport(t, &stdout)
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
	base := `{` + minimalMembers + `, %s"evidence": {"sbomSuffix": ".spdx.json", ` +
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
			e := newTestEnv(t)
			snap := evidenceSnapshot(t)

			if err := os.WriteFile(snap.policy, fmt.Appendf(nil, base, tc.pop), 0o600); err != nil {
				t.Fatal(err)
			}

			var stdout, stderr bytes.Buffer

			code := runIn(t, e, []string{
				"assert", "evidence", "--org", "acme", "--policy", snap.policy, "--snapshot", snap.dir, "--json",
			}, &stdout, &stderr)

			doc := decodeReport(t, &stdout)

			if tc.want == "" {
				if code != exitOK || doc.Verdict == nil || *doc.Verdict != "PASS" {
					t.Fatalf("Run = %d, verdict = %v, want a clean reconciled walk\nstderr: %s",
						code, doc.Verdict, stderr.String())
				}

				return
			}

			if code != exitBlind || doc.Verdict == nil || *doc.Verdict != "CANNOT_JUDGE" {
				t.Fatalf("Run = %d, verdict = %v, want CANNOT_JUDGE", code, doc.Verdict)
			}

			if !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("stderr does not name the divergence %q:\n%s", tc.want, stderr.String())
			}
		})
	}
}

func TestAssertEvidenceUsageRefusals(t *testing.T) {
	snap := evidenceSnapshot(t)

	rows := [][]string{
		{"assert", "evidence", "--policy", snap.policy},
		{"assert", "evidence", "--org", "acme"},
		{"assert", "evidence", "--org", "acme", "--repo", "acme/widget", "--policy", snap.policy},
		{"assert", "evidence", "--repo", "solo", "--policy", snap.policy},
		{"assert", "evidence", "--org", "acme", "--policy", snap.policy, "--snapshot", snap.dir, "--capture", snap.dir},
		{"assert", "evidence", "--org", "acme", "--policy", "/no/such/policy.json"},
	}

	for _, args := range rows {
		t.Run(strings.Join(args[2:], " "), func(t *testing.T) {
			e := newTestEnv(t)
			var stdout, stderr bytes.Buffer

			if code := runIn(t, e, args, &stdout, &stderr); code != exitUsage {
				t.Fatalf("Run = %d, want %d; stderr: %s", code, exitUsage, stderr.String())
			}
		})
	}

	t.Run("a malformed debt file refuses", func(t *testing.T) {
		e := newTestEnv(t)
		debt := filepath.Join(t.TempDir(), "debt.txt")
		if err := os.WriteFile(debt, []byte("not a debt line\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer

		code := runIn(t, e, []string{
			"assert", "evidence", "--org", "acme", "--policy", snap.policy, "--snapshot", snap.dir, "--debt", debt,
		}, &stdout, &stderr)
		if code != exitUsage {
			t.Fatalf("Run = %d, want %d", code, exitUsage)
		}
	})
}

// blastFiles is a replayable org and the decisions made about it: the
// snapshot, its policy, and the VEX directory.
type blastFiles struct {
	snapshotFiles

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

	files := map[string]string{
		"snap/acme/repos.json":                                  `[{"name": "widget"}]`,
		"snap/acme/widget/tags.json":                            `["v1.0.0"]`,
		"snap/acme/widget/releases/v1.0.0/assets.json":          `["app.spdx.json"]`,
		"snap/acme/widget/releases/v1.0.0/assets/app.spdx.json": sbom,
		"snap/acme/widget/attestations/" + digest + ".json":     `[{"bundle": 1}]`,
		"policy.json": `{` + minimalMembers + `, "evidence": {"sbomSuffix": ".spdx.json", ` +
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
		dir:    filepath.Join(dir, "snap"),
		policy: filepath.Join(dir, "policy.json"),
		vex:    filepath.Join(dir, "vex"),
	}
}

// cliScanner scripts the scanner for CLI tests.
type cliScanner struct{ out string }

func (s cliScanner) Scan(context.Context, []byte) ([]byte, error) { return []byte(s.out), nil }

func TestAssertBlastRadiusEndToEnd(t *testing.T) {
	e := newTestEnv(t)
	blast := blastSnapshot(t)
	withScanner(e, cliScanner{out: `{"results": [{"packages": [{
	  "package": {"name": "serde_cbor", "version": "0.11.2", "ecosystem": "crates.io"},
	  "vulnerabilities": [{"id": "RUSTSEC-2021-0127", "affected": []}]}]}]}`})

	var stdout, stderr bytes.Buffer

	code := runIn(t, e, []string{
		"assert", "blast-radius", "--org", "acme", "--policy", blast.policy, "--vex", blast.vex,
		"--snapshot", blast.dir, "--json",
	}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
	}

	doc := decodeReport(t, &stdout)
	if doc.Verdict == nil || *doc.Verdict != "PASS" {
		t.Fatalf("verdict = %v, want PASS", doc.Verdict)
	}
}

func TestAssertBlastRadiusUsageRefusals(t *testing.T) {
	blast := blastSnapshot(t)

	rows := [][]string{
		{"assert", "blast-radius", "--policy", blast.policy, "--vex", blast.vex},
		{"assert", "blast-radius", "--org", "acme", "--vex", blast.vex},
		{"assert", "blast-radius", "--org", "acme", "--policy", blast.policy},
		{
			"assert", "blast-radius", "--org", "acme", "--policy", blast.policy, "--vex", blast.vex,
			"--snapshot", blast.dir, "--capture", blast.dir,
		},
	}

	for _, args := range rows {
		t.Run(strings.Join(args[2:], " "), func(t *testing.T) {
			e := newTestEnv(t)
			var stdout, stderr bytes.Buffer

			if code := runIn(t, e, args, &stdout, &stderr); code != exitUsage {
				t.Fatalf("Run = %d, want %d", code, exitUsage)
			}
		})
	}

	t.Run("a malformed vex document refuses", func(t *testing.T) {
		e := newTestEnv(t)
		bad := t.TempDir()
		if err := os.WriteFile(filepath.Join(bad, "x.openvex.json"), []byte("not json"), 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer

		code := runIn(t, e, []string{
			"assert", "blast-radius", "--org", "acme", "--policy", blast.policy, "--vex", bad, "--snapshot", blast.dir,
		}, &stdout, &stderr)
		if code != exitUsage {
			t.Fatalf("Run = %d, want %d", code, exitUsage)
		}
	})

	t.Run("an absent vex directory decides nothing and gates", func(t *testing.T) {
		e := newTestEnv(t)
		withScanner(e, cliScanner{out: `{"results": [{"packages": [{
		  "package": {"name": "serde_cbor", "version": "0.11.2", "ecosystem": "crates.io"},
		  "vulnerabilities": [{"id": "RUSTSEC-2021-0127", "affected": []}]}]}]}`})

		var stdout, stderr bytes.Buffer

		code := runIn(t, e, []string{
			"assert", "blast-radius", "--org", "acme", "--policy", blast.policy,
			"--vex", filepath.Join(t.TempDir(), "no-such-dir"), "--snapshot", blast.dir,
		}, &stdout, &stderr)
		if code != exitRefused {
			t.Fatalf("Run = %d, want %d — nothing decided must gate", code, exitRefused)
		}
	})
}

// storeForge serves scripted attestation bundles for the attestor.
type storeForge struct {
	scriptedOCI

	bundles []jsonx.Raw
	err     error
}

func (s *storeForge) Attestations(_ context.Context, _, _, _ string) ([]jsonx.Raw, error) {
	return s.bundles, s.err
}

func (s *storeForge) Repos(string) ([]string, error) { return nil, nil }

func (s *storeForge) ReleaseTags(_ context.Context, _, _ string) ([]string, error) { return nil, nil }

var errNoReleaseDate = errors.New("this fixture serves no release date")

func (s *storeForge) ReleaseAssets(_ context.Context, _, _, _ string) ([]string, error) {
	return nil, nil
}

func (s *storeForge) ReleaseDate(_ context.Context, _, _, _ string) (time.Time, error) {
	return time.Time{}, errNoReleaseDate
}
func (s *storeForge) Asset(_ context.Context, _, _, _, _ string) ([]byte, error) { return nil, nil }

//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (s *storeForge) FileAt(_ context.Context, _, _, _, _ string) ([]byte, bool, error) {
	return nil, false, nil
}

func (s *storeForge) PackageVersionDigest(_ context.Context, _, _, _ string) (string, error) {
	return "", nil
}

func (s *storeForge) Workflows(_ context.Context, _, _ string) ([]workflow.File, error) {
	return nil, nil
}

func (s *storeForge) FailedRuns(_ context.Context, _, _, _ string) ([]string, error) { return nil, nil }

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

// TestStoreAttestor pins the rule that decides whether a stored
// attestation counts: it must verify, carry the required predicate,
// and (when pins are given) be signed from one of them.
func TestStoreAttestor(t *testing.T) {
	t.Parallel()

	one := []jsonx.Raw{jsonx.Raw(`{"bundle": 1}`)}
	pin := strings.Repeat("a", 40)

	tests := []struct {
		name      string
		forge     storeForge
		bv        attestorBV
		pins      []string
		predicate string
		wantErr   string
	}{
		{
			"a verifying bundle with no pin required passes",
			storeForge{bundles: one},
			attestorBV{payload: okStatement},
			nil, "", "",
		},
		{
			"a verifying bundle signed at an expected pin passes",
			storeForge{bundles: one},
			attestorBV{payload: okStatement, pin: pin},
			[]string{pin},
			"", "",
		},
		{
			"a bundle signed at an unexpected pin refuses",
			storeForge{bundles: one},
			attestorBV{payload: okStatement, pin: "b"},
			[]string{pin},
			"", "not the declared pin",
		},
		{
			"a bundle carrying the wrong predicate refuses",
			storeForge{bundles: one},
			attestorBV{payload: okStatement},
			nil,
			"https://acme.example/other/v1", "predicate type is not",
		},
		{
			"a bundle carrying the required predicate passes",
			storeForge{bundles: one},
			attestorBV{payload: okStatement},
			nil,
			"https://acme.example/approval/v1", "",
		},
		{
			"an empty store refuses by name",
			storeForge{},
			attestorBV{payload: okStatement},
			nil, "", "holds no attestation",
		},
		{
			"a refused signature surfaces",
			storeForge{bundles: one},
			attestorBV{err: errors.New("cert not trusted")},
			nil, "", "cert not trusted",
		},
		{
			"a store read failure surfaces as such",
			storeForge{err: errors.New("store torn")},
			attestorBV{payload: okStatement},
			nil, "", "store torn",
		},
		{
			"a verified payload that is not a statement refuses",
			storeForge{bundles: one},
			attestorBV{payload: "not json"},
			nil,
			"https://acme.example/approval/v1", "not a statement",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a := storeAttestor{forge: &tt.forge, bv: tt.bv, issuer: "https://issuer.example"}

			candidates := []assert.Candidate{{
				Identity: "https://github.com/acme/signer/.github/workflows/sign.yml@refs/heads/main",
			}}
			if len(tt.pins) > 0 {
				candidates = nil
				for _, p := range tt.pins {
					candidates = append(candidates, assert.Candidate{
						Identity: "https://github.com/acme/signer/.github/workflows/sign.yml@" + p, SignerPin: p,
					})
				}
			}

			err := a.Verify(t.Context(), "acme", "widget", "sha256:"+strings.Repeat("c", 64), candidates, tt.predicate)

			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("Verify = %v, want nil", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("Verify = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

// workflowBV scripts the published-artifact path beside the exact
// one, recording each identity it is asked to prove under.
type workflowBV struct {
	attestorBV

	asked *[]string
}

func (b workflowBV) AttestationFromWorkflow(
	raw []byte, id *trust.WorkflowIdentity, hex string,
) (*trust.Verified, error) {
	*b.asked = append(*b.asked, id.String())

	return b.Attestation(raw, trust.Identity{}, hex)
}

// TestStoreAttestorWorkflow pins a published artifact's candidate
// (stele#402): it is proven through the separate workflow path under
// the attestor's own issuer, its anchors are refused before any proof
// when malformed, its predicate is still required, and a boundary that
// cannot prove one refuses rather than passing.
func TestStoreAttestorWorkflow(t *testing.T) {
	t.Parallel()

	const signer = "https://github.com/acme/signer/.github/workflows/sign.yml"

	one := []jsonx.Raw{jsonx.Raw(`{"bundle": 1}`)}
	published := assert.WorkflowCandidate{
		Workflow: signer, Owner: "acme", Ref: "refs/tags/v1.2.3", Runner: "github-hosted",
	}

	tests := []struct {
		name      string
		bv        func(asked *[]string) verify.BundleVerifier
		issuer    string
		edit      func(*assert.WorkflowCandidate)
		predicate string
		want      string // "" for verified
	}{
		{
			name: "a published artifact verifies under its workflow identity",
			bv: func(asked *[]string) verify.BundleVerifier {
				return workflowBV{payload: okStatement, asked: asked}
			},
			predicate: "https://acme.example/approval/v1",
		},
		{
			name: "its predicate is still required",
			bv: func(asked *[]string) verify.BundleVerifier {
				return workflowBV{payload: okStatement, asked: asked}
			},
			predicate: "https://acme.example/other/v1", want: "predicate type is not https://acme.example/other/v1",
		},
		{
			name: "a refused signature surfaces",
			bv: func(asked *[]string) verify.BundleVerifier {
				return workflowBV{err: errors.New("cert not trusted"), asked: asked}
			},
			want: "cert not trusted",
		},
		{
			name: "a ref that is not fully qualified refuses before any proof",
			bv: func(asked *[]string) verify.BundleVerifier {
				return workflowBV{payload: okStatement, asked: asked}
			},
			edit: func(c *assert.WorkflowCandidate) { c.Ref = "v1.2.3" },
			want: `trust: source ref "v1.2.3" is not a fully qualified ref`,
		},
		{
			name: "the attestor's issuer completes the identity",
			bv: func(asked *[]string) verify.BundleVerifier {
				return workflowBV{payload: okStatement, asked: asked}
			},
			issuer: "-", want: `trust: issuer "" is not an https URL`,
		},
		{
			name: "a boundary that cannot prove a published artifact refuses",
			bv:   func(*[]string) verify.BundleVerifier { return attestorBV{payload: okStatement} },
			want: "this verifier cannot prove an artifact another run signed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var asked []string

			issuer := "https://issuer.example"
			if tt.issuer == "-" {
				issuer = ""
			}

			candidate := published
			if tt.edit != nil {
				tt.edit(&candidate)
			}

			a := storeAttestor{forge: &storeForge{bundles: one}, bv: tt.bv(&asked), issuer: issuer}

			err := a.Verify(t.Context(), "acme", "", "sha256:"+strings.Repeat("c", 64),
				[]assert.Candidate{{Workflow: &candidate}}, tt.predicate)

			switch {
			case tt.want == "" && err != nil:
				t.Fatalf("Verify = %v, want nil", err)
			case tt.want == "" && !reflect.DeepEqual(asked, []string{
				signer + "@* from https://github.com/acme at refs/tags/v1.2.3 on github-hosted",
			}):
				t.Fatalf("proven under %q", asked)
			case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
				t.Fatalf("Verify = %v, want the refusal %q", err, tt.want)
			}
		})
	}
}

// storeSnapshot writes a snapshot plus a policy declaring the store
// halves, so the CLI's trusted-root and pin-file guards are reachable.
func storeSnapshot(t *testing.T) snapshotFiles {
	t.Helper()

	snap := evidenceSnapshot(t).dir
	dir := filepath.Dir(snap)
	policy := filepath.Join(dir, "store-policy.json")

	content := `{"schema": 10, "issuer": "https://token.actions.githubusercontent.com",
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

	return snapshotFiles{dir: snap, policy: policy}
}

// TestStoreHalvesDeclared: a scope or the continuous leg owes the walk
// a root; a section of upstream entries alone owes none, because the
// walk never reads them and they judge unsigned provenance.
func TestStoreHalvesDeclared(t *testing.T) {
	t.Parallel()

	load := func(evidence string) *assert.Policy {
		return auditPolicy(t, `{`+minimalMembers+`,
		  "evidence": {"sbomSuffix": ".spdx.json", "checksums": "checksums.txt",
		    "umbrellaBundle": "attestations.intoto.jsonl", "manifestAsset": "evidence-manifest.json",
		    "classes": {"oci-image": {"bundles": ["attestations-image.intoto.jsonl"]}}`+evidence+`}}`)
	}

	if storeHalvesDeclared(load("")) {
		t.Fatal("a policy with no store half owes a root")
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
		e := newTestEnv(t)
		var stdout, stderr bytes.Buffer

		code := runIn(t, e, []string{
			"assert", "evidence", "--org", "acme", "--policy", snap.policy, "--snapshot", snap.dir,
		}, &stdout, &stderr)
		if code != exitUsage {
			t.Fatalf("Run = %d, want %d", code, exitUsage)
		}

		// Naming no local document takes the TUF origin, which the
		// package fence refuses. What this pins is that the halves
		// went looking for trust material at all.
		if !strings.Contains(stderr.String(), "tuf ") {
			t.Fatalf("stderr = %q, want the run to have resolved a root", stderr.String())
		}
	})

	t.Run("an unreadable trusted root refuses", func(t *testing.T) {
		e := newTestEnv(t)
		var stdout, stderr bytes.Buffer

		code := runIn(t, e, []string{
			"assert", "evidence", "--org", "acme", "--policy", snap.policy, "--snapshot", snap.dir,
			"--trusted-root", "/no/such/root.json",
		}, &stdout, &stderr)
		if code != exitUsage {
			t.Fatalf("Run = %d, want %d", code, exitUsage)
		}
	})

	t.Run("a declared pin file absent from the checkout refuses by name", func(t *testing.T) {
		e := newTestEnv(t)
		e.pulls(cleanOCI())

		root := filepath.Join(t.TempDir(), "root.json")
		if err := os.WriteFile(root, []byte(`{"any": "bytes — the seam swallows them"}`), 0o600); err != nil {
			t.Fatal(err)
		}

		e.proves(attestorBV{payload: okStatement})

		var stdout, stderr bytes.Buffer

		code := runIn(t, e, []string{
			"assert", "evidence", "--org", "acme", "--policy", snap.policy, "--snapshot", snap.dir,
			"--trusted-root", root, "--json",
		}, &stdout, &stderr)
		if code != exitUsage {
			t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s", code, exitUsage, stdout.String(), stderr.String())
		}

		if !strings.Contains(stderr.String(), "no-such-pins.toml") {
			t.Fatalf("stderr = %q, want the refusal to name the declared pin file", stderr.String())
		}
	})

	t.Run("an unknown depth refuses by name", func(t *testing.T) {
		e := newTestEnv(t)
		var stdout, stderr bytes.Buffer

		code := runIn(t, e, []string{
			"assert", "evidence", "--org", "acme", "--policy", snap.policy, "--snapshot", snap.dir,
			"--trusted-root", "/no/such/root.json", "--depth", "bottomless",
		}, &stdout, &stderr)
		if code != exitUsage || !strings.Contains(stderr.String(), "bottomless") {
			t.Fatalf("Run = %d, stderr = %q — want the depth refusal", code, stderr.String())
		}
	})

	t.Run("a root plus a present pin file walks clean", func(t *testing.T) {
		e := newTestEnv(t)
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
		attDir := filepath.Join(snap.dir, "acme", ".github", "attestations")
		if err := os.MkdirAll(attDir, 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(attDir, baseHex+".json"), []byte(`[{"bundle": true}]`), 0o600); err != nil {
			t.Fatal(err)
		}

		e.proves(attestorBV{payload: okStatement})

		var stdout, stderr bytes.Buffer

		code := runIn(t, e, []string{
			"assert", "evidence", "--org", "acme", "--policy", snap.policy, "--snapshot", snap.dir,
			"--trusted-root", root, "--base-pins", "org-pins=" + pins, "--json",
		}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
		}
	})
}

// tagsWorld builds the tag-audit world as a real repository the run
// fetches (stele#384): one annotated, signed tag on a linked revision,
// with the chain genesis one commit earlier. It returns the policy.
func tagsWorld(t *testing.T, e *env) string {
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
func tagsPolicy(t *testing.T) string {
	t.Helper()

	return tagsPolicyFrom(t, `{"widget": "v0.1.0"}`)
}

// tagsPolicyFrom is that policy with the signing epochs given.
func tagsPolicyFrom(t *testing.T, epochs string) string {
	t.Helper()

	return writePolicy(t, withSections(t, testPolicy, evidenceDeclaring("")+`, `+
		`"tags": {"tagPattern": "^v[0-9]", "taggerName": "release-mint[bot]", `+
		`"identityPattern": "^https://github\\.com/acme/", "proofFloor": {"floor": "certificate-transparency"}, `+
		`"epochs": `+epochs+`}`))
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
	e := newTestEnv(t)
	policy := tagsWorld(t, e)
	e.provesTags(scriptedTagVerifier{})

	root := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(root, []byte(`{"seam": "swallows this"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	code := runIn(t, e, []string{
		"assert", "tags", "--repo", "acme/widget", "--policy", policy, "--trusted-root", root,
	}, &stdout, &stderr)
	if code != exitOK {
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
	e := newTestEnv(t)
	policy := withoutSection(t, tagsWorld(t, e), "source")
	e.provesTags(scriptedTagVerifier{})

	root := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(root, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	code := runIn(t, e, []string{
		"assert", "tags", "--repo", "acme/widget", "--policy", policy, "--trusted-root", root,
	}, &stdout, &stderr)
	if code != exitOK {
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
	e := newTestEnv(t)
	policy := tagsWorld(t, e)
	e.provesTags(scriptedTagVerifier{err: errors.New("chains to no trusted authority")})

	root := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(root, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	code := runIn(t, e, []string{
		"assert", "tags", "--repo", "acme/widget", "--policy", policy, "--trusted-root", root,
	}, &stdout, &stderr)
	if code != exitRefused {
		t.Fatalf("Run = %d, want %d\nstdout: %s", code, exitRefused, stdout.String())
	}
}

func TestAssertTagsUsageRefusals(t *testing.T) {
	e := newTestEnv(t)
	policy := tagsWorld(t, e)

	rows := [][]string{
		{"assert", "tags", "--policy", policy},
		{"assert", "tags", "--org", "acme", "--repo", "acme/widget", "--policy", policy},
		{"assert", "tags", "--repo", "solo", "--policy", policy},
		{"assert", "tags", "--repo", "acme/widget"},
		// Signing epochs declared: the run goes looking for trust
		// material rather than skipping the audit — no local document
		// takes the TUF origin, which the package fence refuses.
		{"assert", "tags", "--repo", "acme/widget", "--policy", policy},
	}

	for _, args := range rows {
		t.Run(strings.Join(args[2:], " "), func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			if code := runIn(t, e, args, &stdout, &stderr); code != exitUsage {
				t.Fatalf("Run = %d, want %d; stderr: %s", code, exitUsage, stderr.String())
			}
		})
	}
}

// TestLoadTagTrust exercises the real trust binding over the seed
// trusted root: construction succeeds, junk signatures refuse, and a
// malformed identity pattern refuses at build.
func TestLoadTagTrust(t *testing.T) {
	t.Parallel()

	rootJSON, err := os.ReadFile("../trust/testdata/trusted-root-seed.json")
	if err != nil {
		t.Skipf("no seed root: %v", err)
	}

	tv, err := loadTagTrust(rootJSON, "^https://github\\.com/acme/", "https://token.example.com")
	if err != nil {
		t.Fatalf("loadTagTrust: %v", err)
	}

	if _, verr := tv.Verify(t.Context(), []byte("payload"), []byte("junk"), "certificate-transparency"); verr == nil {
		t.Fatal("a junk signature verified")
	}

	if _, berr := loadTagTrust(rootJSON, "(", "https://token.example.com"); berr == nil {
		t.Fatal("a malformed identity pattern built a verifier")
	}

	if _, rerr := loadTagTrust([]byte("junk"), ".*", "https://token.example.com"); rerr == nil {
		t.Fatal("a junk trusted root built a verifier")
	}
}

func TestAssertTagsPolicyWithoutSection(t *testing.T) {
	e := newTestEnv(t)
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.json")
	doc := `{` + minimalMembers + `, "evidence": {"sbomSuffix": ".spdx.json", "checksums": "c.txt",
	  "umbrellaBundle": "u.jsonl", "manifestAsset": "m.json", 	  "classes": {"a": {"bundles": ["b"]}}}}`

	if err := os.WriteFile(policy, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	if code := runIn(t, e, []string{"assert", "tags", "--repo", "acme/widget", "--policy", policy},
		&stdout, &stderr); code != exitUsage {
		t.Fatalf("Run = %d, want %d", code, exitUsage)
	}

	if !strings.Contains(stderr.String(), "no tags section") {
		t.Errorf("stderr = %q, want the section refusal", stderr.String())
	}
}

func TestAssertTagsJSONAndWalkFailure(t *testing.T) {
	e := newTestEnv(t)
	policy := tagsWorld(t, e)
	e.provesTags(scriptedTagVerifier{})

	root := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(root, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("json emits one PASS document", func(t *testing.T) {
		var stdout, stderr bytes.Buffer

		code := runIn(t, e, []string{
			"assert", "tags", "--repo", "acme/widget", "--policy", policy, "--trusted-root", root, "--json",
		}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("Run = %d, stderr: %s", code, stderr.String())
		}

		doc := decodeReport(t, &stdout)
		if doc.Verdict == nil || *doc.Verdict != "PASS" {
			t.Fatalf("verdict = %v, want PASS", doc.Verdict)
		}
	})

	t.Run("a torn walk seals CANNOT_JUDGE", func(t *testing.T) {
		var stdout, stderr bytes.Buffer

		// A repository whose history is not there to fetch: the walk
		// could not see it, which says nothing about its tags.
		code := runIn(t, e, []string{
			"assert", "tags", "--repo", "acme/gone", "--policy", policy, "--trusted-root", root,
		}, &stdout, &stderr)
		if code != exitBlind {
			t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s",
				code, exitBlind, stdout.String(), stderr.String())
		}
	})

	t.Run("an unreadable policy refuses", func(t *testing.T) {
		var stdout, stderr bytes.Buffer

		if code := runIn(t, e, []string{"assert", "tags", "--repo", "acme/widget", "--policy", "/no/such"},
			&stdout, &stderr); code != exitUsage {
			t.Fatalf("Run = %d, want %d", code, exitUsage)
		}
	})

	t.Run("a bad flag refuses", func(t *testing.T) {
		var stdout, stderr bytes.Buffer

		if code := runIn(t, e, []string{"assert", "tags", "--conjure"}, &stdout, &stderr); code != exitUsage {
			t.Fatalf("Run = %d, want %d", code, exitUsage)
		}
	})
}
