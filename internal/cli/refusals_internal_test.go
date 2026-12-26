// The refusals and the two forge modes that the end-to-end tests do
// not reach: bad flags, exclusive flags, unreadable and unparsable
// inputs, capture-through, and the loaders' own guards. Each row
// breaks exactly one thing and names the refusal it must produce — a
// usage error that silently became a shallower walk is the failure
// mode these guards exist for.

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/trust"
)

// baseScopeName is the pin-file scope every base-images fixture here
// declares — the name --base-pins addresses it by.
const baseScopeName = "org-pins"

// baseImagesPolicy loads a policy declaring one pin-file approval
// scope, which is what makes the store halves' inputs required.
func baseImagesPolicy(t *testing.T, pinFile string) *assert.Policy {
	t.Helper()

	content := `{` + minimalMembers + `,
	  "evidence": {"sbomSuffix": ".spdx.json", "checksums": "checksums.txt",
	    "umbrellaBundle": "attestations.intoto.jsonl", "manifestAsset": "evidence-manifest.json",
	    "classes": {"oci-image": {"bundles": ["b.jsonl"]}},
	    "baseImages": {"scopes": [{"name": "` + baseScopeName + `", "mechanism": "pin-file",
	      "pinFile": "` + pinFile + `", "attestorRepo": ".github",
	      "attestorIdentity": "https://github.com/acme/.github/.github/workflows/base-attest.yml@refs/heads/main",
	      "predicateType": "https://acme.example/approval/v1"}]}}}`

	return auditPolicy(t, content)
}

// overridePins spells one --base-pins override for the fixture scope.
func overridePins(path string) basePins {
	if path == "" {
		return nil
	}

	return basePins{baseScopeName: path}
}

// TestAssertCaptureThrough pins the capture mode on the walking targets
// that read the forge: the walk answers AND leaves a snapshot behind. A capture
// that recorded nothing would still exit 0, so the directory is the
// assertion.
func TestAssertCaptureThrough(t *testing.T) {
	t.Run("evidence", func(t *testing.T) {
		e := newTestEnv(t)
		snap := evidenceSnapshot(t)
		e.reads(snapshotAt(t, snap.dir))

		into := filepath.Join(t.TempDir(), "capture")

		var stdout, stderr bytes.Buffer

		if code := runIn(t, e, []string{"assert", "evidence", "--org", "acme", "--policy", snap.policy, "--capture", into},
			&stdout, &stderr); code != exitOK {
			t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
		}

		assertRecorded(t, into)
	})

	t.Run("blast-radius", func(t *testing.T) {
		e := newTestEnv(t)
		blast := blastSnapshot(t)
		e.reads(snapshotAt(t, blast.dir))
		// The policy declares a canary, so the scan must report it:
		// anything else is CANNOT_JUDGE, and the capture would not be
		// what failed.
		withScanner(e, cliScanner{out: `{"results": [{"packages": [{
		  "package": {"name": "serde_cbor", "version": "0.11.2", "ecosystem": "crates.io"},
		  "vulnerabilities": [{"id": "RUSTSEC-2021-0127", "affected": []}]}]}]}`})

		into := filepath.Join(t.TempDir(), "capture")

		var stdout, stderr bytes.Buffer

		code := runIn(t, e, []string{
			"assert", "blast-radius", "--org", "acme", "--policy", blast.policy, "--vex", blast.vex, "--capture", into,
		}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
		}

		assertRecorded(t, into)
	})
}

// assertRecorded fails unless the capture directory holds something.
func assertRecorded(t *testing.T, dir string) {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("the capture wrote no directory: %v", err)
	}

	if len(entries) == 0 {
		t.Fatal("the capture directory is empty — the walk recorded nothing it read")
	}
}

// TestAssertUsageMatrix walks the flag guards of the three walking
// targets in one table: each row is one broken flag combination and
// the refusal it must name.
func TestAssertUsageMatrix(t *testing.T) {
	dir := t.TempDir()

	notAPolicy := filepath.Join(dir, "not-a-policy.json")
	if err := os.WriteFile(notAPolicy, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	evidencePolicy := evidenceSnapshot(t).policy
	blast := blastSnapshot(t)
	tagsPol := tagsPolicy(t)

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"evidence: a bad flag", []string{"assert", "evidence", "--conjure"}, ""},
		{
			"evidence: both populations",
			[]string{"assert", "evidence", "--org", "acme", "--repo", "acme/widget", "--policy", evidencePolicy},
			"exclusive",
		},
		{
			"evidence: a repo without an owner",
			[]string{"assert", "evidence", "--repo", "widget", "--policy", evidencePolicy},
			"owner/name",
		},
		{
			"evidence: snapshot and capture together",
			[]string{
				"assert", "evidence", "--org", "acme", "--policy", evidencePolicy,
				"--snapshot", dir, "--capture", dir,
			},
			"exclusive",
		},
		{
			"evidence: an unknown depth",
			[]string{"assert", "evidence", "--org", "acme", "--policy", evidencePolicy, "--depth", "deepish"},
			"is not a depth",
		},
		{
			// A replay of a run whose pins are git objects would fetch
			// them live (stele#384): refused by name, with what to run.
			"evidence: full depth will not replay from a snapshot",
			[]string{
				"assert", "evidence", "--org", "acme", "--policy", evidencePolicy, "--depth", "full",
				"--snapshot", dir,
			},
			"--snapshot cannot replay --depth full: the release pins are read through git, and a snapshot holds" +
				" no git objects — run --depth full against the live forge, or replay at presence depth",
		},
		{
			"evidence: full depth will not claim a capture of its pins",
			[]string{
				"assert", "evidence", "--org", "acme", "--policy", evidencePolicy, "--depth", "full",
				"--capture", dir,
			},
			"--capture cannot record --depth full: the release pins are read through git, and a capture records" +
				" no git objects — capture at presence depth, or run --depth full without --capture",
		},
		{
			"evidence: full depth resolves a root rather than skipping",
			[]string{
				"assert", "evidence", "--org", "acme", "--policy", evidencePolicy,
				"--depth", "full",
			},
			"tuf ",
		},
		{
			"evidence: an unreadable policy",
			[]string{"assert", "evidence", "--org", "acme", "--policy", filepath.Join(dir, "absent.json")},
			"absent.json",
		},
		{
			"evidence: a policy that is not one",
			[]string{"assert", "evidence", "--org", "acme", "--policy", notAPolicy},
			"issuer must be present",
		},
		{"blast-radius: a bad flag", []string{"assert", "blast-radius", "--conjure"}, ""},
		{
			"blast-radius: both populations",
			[]string{
				"assert", "blast-radius", "--org", "acme", "--repo", "acme/widget",
				"--policy", blast.policy, "--vex", blast.vex,
			},
			"exclusive",
		},
		{
			"blast-radius: a repo without an owner",
			[]string{"assert", "blast-radius", "--repo", "widget", "--policy", blast.policy, "--vex", blast.vex},
			"owner/name",
		},
		{
			"blast-radius: an unreadable policy",
			[]string{
				"assert", "blast-radius", "--org", "acme",
				"--policy", filepath.Join(dir, "absent.json"), "--vex", blast.vex,
			},
			"absent.json",
		},
		{
			"blast-radius: a policy that is not one",
			[]string{"assert", "blast-radius", "--org", "acme", "--policy", notAPolicy, "--vex", blast.vex},
			"issuer must be present",
		},
		{
			"tags: a policy that is not one",
			[]string{"assert", "tags", "--org", "acme", "--policy", notAPolicy},
			"issuer must be present",
		},
		{
			"tags: an unreadable trusted root",
			[]string{
				"assert", "tags", "--repo", "acme/widget", "--policy", tagsPol,
				"--trusted-root", filepath.Join(dir, "absent-root.json"),
			},
			"absent-root.json",
		},
		{
			"tags: signatures owed resolve a root rather than skipping",
			[]string{"assert", "tags", "--repo", "acme/widget", "--policy", tagsPol},
			"tuf ",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			var stdout, stderr bytes.Buffer

			if code := runIn(t, e, tc.args, &stdout, &stderr); code != exitUsage {
				t.Fatalf("Run = %d, want %d\nstderr: %s", code, exitUsage, stderr.String())
			}

			if tc.want != "" && !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("stderr = %q, want it to name %q", stderr.String(), tc.want)
			}
		})
	}
}

// TestAssertTagsUnsignedOnly: where every repository the walk judges is
// declared unsigned no signature is owed, so no trusted root is needed
// and the walk gets no verifier — the declaration decides, never a
// default. A repository off the source track is not judged, so it asks
// for no root whatever it signs.
func TestAssertTagsUnsignedOnly(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name  string
		pop   string
		scope []string
	}{
		{"every repository is unsigned", "", []string{"--repo", "acme/widget"}},
		{
			"the only signing repository is off the source track",
			`"population": {"repositories": [{"repo": "widget"}, ` +
				`{"repo": "site", "tracks": ["build"], "reason": "tags nothing itself"}]}`,
			[]string{"--org", "acme"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := popEnv(t, &popForge{repos: []gh.Repo{{Name: "widget"}, {Name: "site"}}})
			tagsWorld(t, e)

			e.resolveTrustedRoot = func(context.Context, trust.RootPlan) ([]byte, error) {
				t.Error("a trusted root was resolved for a walk with nothing to verify")

				return nil, errUnusedSeam
			}
			e.newTagVerifier = func([]byte, string, string) (assert.TagVerifier, error) {
				t.Error("a verifier was built for a walk with nothing to verify")

				return nil, errUnusedSeam
			}

			policy := tagsPolicy(t, "widget")
			if tt.pop != "" {
				policy = writePolicy(t, withSections(t, mustRead(t, policy), tt.pop))
			}

			var stdout, stderr bytes.Buffer

			code := runIn(t, e, append([]string{"assert", "tags", "--policy", policy}, tt.scope...), &stdout, &stderr)
			if code != exitOK {
				t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s", code, exitOK, stdout.String(), stderr.String())
			}
		})
	}
}

// TestAssertTagsWithNoSubject: a repository declared off the source
// track gives the walk nothing to judge, and the run says so before it
// asks for a trusted root.
func TestAssertTagsWithNoSubject(t *testing.T) {
	t.Parallel()

	policy := writePolicy(t, withSections(t, mustRead(t, tagsPolicy(t)), `"population": {"repositories": [`+
		`{"repo": "widget", "tracks": ["build"], "reason": "tags nothing itself"}]}`))

	var stdout, stderr bytes.Buffer

	code := runIn(t, newTestEnv(t), []string{
		"assert", "tags", "--repo", "acme/widget", "--policy", policy, "--json",
	}, &stdout, &stderr)
	if code != exitBlind || !strings.Contains(stderr.String(), "outside the source track") {
		t.Fatalf("Run = %d, stderr %q — want %d naming the track", code, stderr.String(), exitBlind)
	}

	if !strings.Contains(stdout.String(), "the population could not be enumerated") {
		t.Errorf("the report does not say its population was never learned:\n%s", stdout.String())
	}
}

// TestAssertTagsRefusesABrokenRoot: the trusted root is read and bound
// before the walk, so bytes that are not a root refuse at load rather
// than at the first signature.
func TestAssertTagsRefusesABrokenRoot(t *testing.T) {
	t.Parallel()

	root := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(root, []byte("not a trusted root"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	code := runIn(t, newTestEnv(t), []string{
		"assert", "tags", "--repo", "acme/widget", "--policy", tagsPolicy(t), "--trusted-root", root,
	}, &stdout, &stderr)
	if code != exitUsage {
		t.Fatalf("Run = %d, want %d", code, exitUsage)
	}

	if !strings.HasPrefix(stderr.String(), "stele assert tags: trusted root: ") {
		t.Errorf("stderr = %q, want the trusted-root refusal", stderr.String())
	}
}

// TestOpenJournalCarriesTheDeclaredLines pins the loader's success
// path: a committed file that parses opens a journal already carrying
// its exceptions, so the run excuses exactly what was reviewed — and
// nothing it did not.
func TestOpenJournalCarriesTheDeclaredLines(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "debt.txt")
	content := "# reviewed 2026-08-01\nacme/widget@v1.0.0(sbom)\n\nacme/gadget@v2.0.0(checksums)\n"

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	j, err := openJournal(path, "evidence")
	if err != nil {
		t.Fatalf("openJournal = %v", err)
	}

	j.Check("acme/widget@v1.0.0", "sbom").Diverged("absent")
	j.Check("acme/gadget@v2.0.0", "checksums").Diverged("absent")
	j.Check("acme/gadget@v2.0.0", "sbom").Diverged("absent")

	rep := report.Seal("assert evidence", "acme", report.PopulationFromListing(2, "releases"),
		j, report.NoCanary(), report.NoJudgedSet())
	if got := rep.Findings(); len(got) != 1 || got[0].Assertion != "sbom" || got[0].Subject != "acme/gadget@v2.0.0" {
		t.Fatalf("findings = %+v, want only the one no line excused", got)
	}
}

// A policy that declares no debtFile declares no exceptions: the
// journal opens empty rather than the run inventing a path.
func TestOpenJournalWithoutAFile(t *testing.T) {
	t.Parallel()

	j, err := openJournal("", "tags")
	if err != nil || j == nil {
		t.Fatalf("openJournal = %v, %v", j, err)
	}

	j.Check("acme/widget@v1.0.0", "tag:signature").Diverged("unsigned")

	rep := report.Seal("assert tags", "acme", report.PopulationFromListing(1, "tags"),
		j, report.NoCanary(), report.NoJudgedSet())
	if rep.Verdict() != report.VerdictFail {
		t.Fatalf("verdict = %s, want FAIL — nothing excuses what nobody wrote down", rep.Verdict())
	}
}

// A malformed line is a usage refusal, never a skip: a reviewed file
// that parses as nothing would excuse nothing silently.
func TestOpenJournalRefusesAMalformedLine(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "debt.txt")
	if err := os.WriteFile(path, []byte("not a debt line\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer

	_, err := openJournal(path, "tags")
	if code := conclude(t.Context(), &stderr, err); code != exitUsage {
		t.Fatalf("openJournal = %d, want the usage refusal", code)
	}

	if !strings.Contains(stderr.String(), "stele assert tags:") {
		t.Errorf("stderr = %q, want the refusal to name the target that read the file", stderr.String())
	}
}

// TestReadVEXDirGuards walks the decision loader's own reads: a
// path that is not a directory refuses, non-VEX entries are skipped
// rather than parsed, and an entry that cannot be read refuses.
func TestReadVEXDirGuards(t *testing.T) {
	t.Parallel()

	t.Run("a path that is not a directory refuses", func(t *testing.T) {
		t.Parallel()

		notADir := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}

		if _, err := readVEXDir(notADir); err == nil {
			t.Fatal("readVEXDir accepted it, want the refusal")
		}
	})

	t.Run("non-VEX entries are skipped", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()

		// A directory, and a file that is not a decision document:
		// neither is triage, and neither may abort the load.
		if err := os.MkdirAll(filepath.Join(dir, "sub.openvex.json.d"), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("not a decision"), 0o600); err != nil {
			t.Fatal(err)
		}

		got, err := readVEXDir(dir)
		if err != nil {
			t.Fatalf("readVEXDir = %v", err)
		}

		if got.Len() != 0 {
			t.Fatalf("readVEXDir decided %d — a directory of no decisions decides nothing", got.Len())
		}
	})

	t.Run("an unreadable decision refuses", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()

		// A decision document that is a link to nothing: the listing
		// names it, the read cannot resolve it. Skipping it would
		// silently drop reviewed triage.
		if err := os.Symlink(filepath.Join(dir, "gone"), filepath.Join(dir, "acme.openvex.json")); err != nil {
			t.Fatal(err)
		}

		if _, err := readVEXDir(dir); err == nil {
			t.Fatal("readVEXDir accepted it, want the refusal")
		}
	})
}

// TestStoreAttestorWithoutCandidates: a subject with stored bundles
// but no candidate identity has nothing to verify against, and the
// refusal must name the empty store rather than pass by exhausting an
// empty loop.
func TestStoreAttestorWithoutCandidates(t *testing.T) {
	t.Parallel()

	a := storeAttestor{
		forge:  &storeForge{bundles: []jsonx.Raw{jsonx.Raw(`{}`)}},
		bv:     attestorBV{},
		issuer: "https://token.example.com",
	}

	err := a.Verify(t.Context(), "acme", "widget", assertDigest, nil, "")
	if !errors.Is(err, errNoAttestation) {
		t.Fatalf("Verify = %v, want errNoAttestation", err)
	}
}

// TestLoadStoreInputsGuards: the store halves are cryptographic, so
// every input they need refuses at load — a broken root, and a pin
// file whose path cannot be read at all (distinct from absent, which
// has its own refusal).
func TestLoadStoreInputsGuards(t *testing.T) {
	dir := t.TempDir()
	root := []byte("not a trusted root")

	t.Run("a root that is not one refuses", func(t *testing.T) {
		e := newTestEnv(t)
		if _, err := loadStoreInputs(e, baseImagesPolicy(t, "no-such-pins.toml"), &storeForge{}, root, nil); err == nil {
			t.Fatal("loadStoreInputs accepted a root that is not one")
		}
	})

	t.Run("a pin file that cannot be read refuses", func(t *testing.T) {
		pins := filepath.Join(dir, "pins.txt")
		if err := os.MkdirAll(pins, 0o750); err != nil {
			t.Fatal(err)
		}

		e := newTestEnv(t)
		e.proves(attestorBV{})

		_, err := loadStoreInputs(e, baseImagesPolicy(t, pins), &storeForge{}, root, overridePins(pins))
		if err == nil || strings.Contains(err.Error(), "absent from this checkout") {
			t.Fatalf("loadStoreInputs = %v, want the read refusal, not the absence one", err)
		}
	})
}

// TestLoadStoreInputsPinFileMessage: the base-pins refusal names its
// remedy (#237). Both directions: an absent pin file refuses AND
// names --base-pins, and a pin file that is there refuses nothing —
// the flag is a remedy, never a requirement.
func TestLoadStoreInputsPinFileMessage(t *testing.T) {
	dir := t.TempDir()

	present := filepath.Join(dir, "pins.toml")
	if err := os.WriteFile(present, []byte("# pins\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	e := newTestEnv(t)
	e.proves(attestorBV{})

	tests := []struct {
		name     string
		declared string
		override string
		want     string // empty: no refusal at all
	}{
		{
			name:     "the declared pin file is absent",
			declared: filepath.Join(dir, "no-such-pins.toml"),
			want:     "is absent from this checkout — pass --base-pins org-pins=<path> to supply it from elsewhere",
		},
		{
			name:     "an overridden pin file is absent",
			declared: present,
			override: filepath.Join(dir, "elsewhere.toml"),
			want:     "is absent from this checkout — pass --base-pins org-pins=<path> to supply it from elsewhere",
		},
		{"the declared pin file is there", present, "", ""},
		{"an overridden pin file is there", filepath.Join(dir, "no-such-pins.toml"), present, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in, err := loadStoreInputs(
				e, baseImagesPolicy(t, tt.declared), &storeForge{}, nil, overridePins(tt.override),
			)

			if tt.want == "" {
				if err != nil {
					t.Fatalf("loadStoreInputs = %v, want no refusal", err)
				}

				if len(in.pinFiles) == 0 {
					t.Fatal("loadStoreInputs returned no pin file, want the read one")
				}

				return
			}

			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("loadStoreInputs = %v, want it to name %q", err, tt.want)
			}
		})
	}
}

// TestBasePinsFlag walks the override's own parsing. The flag names a
// scope because a policy may declare several pin-file scopes, so every
// way it could address the wrong one — or none — is a row.
func TestBasePinsFlag(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
		want string // empty: accepted
	}{
		{"a bare path names no scope", []string{"/tmp/pins.toml"}, "is not <scope>=<path>"},
		{"an empty scope", []string{"=/tmp/pins.toml"}, "is not <scope>=<path>"},
		{"an empty path", []string{"org-pins="}, "is not <scope>=<path>"},
		{"no delimiter at all", []string{"org-pins"}, "is not <scope>=<path>"},
		{
			"one scope named twice",
			[]string{"org-pins=/tmp/a.toml", "org-pins=/tmp/b.toml"},
			`names scope "org-pins" twice`,
		},
		{"two scopes", []string{"a=/tmp/a.toml", "b=/tmp/b.toml"}, ""},
		{"a path carrying the delimiter", []string{"org-pins=/tmp/od=d/pins.toml"}, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var (
				pins basePins
				err  error
			)

			for _, arg := range tt.args {
				if err = pins.Set(arg); err != nil {
					break
				}
			}

			switch {
			case tt.want == "" && err != nil:
				t.Fatalf("Set = %v, want it accepted", err)
			case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
				t.Fatalf("Set = %v, want it to name %q", err, tt.want)
			}
		})
	}
}

// TestBasePinsNamesADeclaredScope: an override for a scope the policy
// has no pin file for is a typo the caller must see. Silently ignoring
// it would read as an override that took effect, which is the shape
// that judges the wrong file while looking green.
func TestBasePinsNamesADeclaredScope(t *testing.T) {
	dir := t.TempDir()

	present := filepath.Join(dir, "pins.toml")
	if err := os.WriteFile(present, []byte("# pins\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	e := newTestEnv(t)
	e.proves(attestorBV{})

	t.Run("a scope the policy never declared", func(t *testing.T) {
		_, err := loadStoreInputs(e, baseImagesPolicy(t, present), &storeForge{}, nil,
			basePins{"no-such-scope": present})
		if err == nil || !strings.Contains(err.Error(), `names scope "no-such-scope"`) {
			t.Fatalf("loadStoreInputs = %v, want the unknown-scope refusal", err)
		}
	})

	t.Run("a scope that takes no pin file", func(t *testing.T) {
		_, err := loadStoreInputs(e, provenanceScopePolicy(t), &storeForge{}, nil,
			basePins{"org-bases": present})
		if err == nil || !strings.Contains(err.Error(), `names scope "org-bases"`) {
			t.Fatalf("loadStoreInputs = %v, want the refusal — a provenance scope reads no pin file", err)
		}
	})

	t.Run("a provenance-only policy needs no pin file at all", func(t *testing.T) {
		in, err := loadStoreInputs(e, provenanceScopePolicy(t), &storeForge{}, nil, nil)
		if err != nil || len(in.pinFiles) != 0 {
			t.Fatalf("loadStoreInputs = (%v, %v), want no pin file demanded", in, err)
		}
	})
}

// provenanceScopePolicy loads a policy whose only approval scope is
// the mechanism that reads no committed file.
func provenanceScopePolicy(t *testing.T) *assert.Policy {
	t.Helper()

	content := `{` + minimalMembers + `,
	  "evidence": {"sbomSuffix": ".spdx.json", "checksums": "checksums.txt",
	    "umbrellaBundle": "attestations.intoto.jsonl", "manifestAsset": "evidence-manifest.json",
	    "classes": {"oci-image": {"bundles": ["b.jsonl"]}},
	    "baseImages": {"scopes": [{"name": "org-bases", "mechanism": "provenance-verified",
	      "fromFile": "Dockerfile", "registryPrefix": "ghcr.io/acme/",
	      "pinPattern": "^ghcr\\.io/acme/(?P<repo>[a-z-]+):(?P<version>[0-9.]+)@sha256:[0-9a-f]{64}$",
	      "identity": "https://github.com/acme/${repo}/.github/workflows/publish.yml@refs/tags/v${version}",
	      "predicateType": "https://slsa.dev/provenance/v1"}]}}}`

	return auditPolicy(t, content)
}

// TestLoadFullDepthRefusesABrokenRoot: the deep leg's own trust
// boundary, refused at load with the real constructor in place.
func TestLoadFullDepthRefusesABrokenRoot(t *testing.T) {
	t.Parallel()

	_, _, err := loadFullDepth(newTestEnv(t), loadTestPolicy(t), []byte("not a trusted root"), noPins{}, false, nil)
	if err == nil {
		t.Fatal("loadFullDepth accepted a root that is not one")
	}
}
