// The refusals and the two forge modes that the end-to-end tests do
// not reach: bad flags, exclusive flags, unreadable and unparsable
// inputs, capture-through, and the loaders' own guards. Each row
// breaks exactly one thing and names the refusal it must produce — a
// usage error that silently became a shallower walk is the failure
// mode these guards exist for.

package assertcmd

import (
	"bytes"
	"context"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// baseScopeName is the pin-file scope every base-images fixture here
// declares — the name --base-pins addresses it by.
const baseScopeName = "org-pins"

// baseImagesPolicy loads a policy declaring one pin-file approval
// scope, which is what makes the store halves' inputs required.
func baseImagesPolicy(t *testing.T, pinFile string) *assert.Policy {
	t.Helper()

	content := `{` + clitest.MinimalMembers + `,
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
		e := newAssertEnv(clitest.NewEnv(t))
		snap := evidenceSnapshot(t)
		e.reads(clitest.SnapshotAt(t, snap.Dir))

		into := filepath.Join(t.TempDir(), "capture")

		var stdout, stderr bytes.Buffer

		code := e.run(t.Context(), []string{
			"assert", "evidence", "--org", "acme", "--policy", snap.Policy, "--capture", into,
		}, &stdout, &stderr)
		if code != command.ExitOK {
			t.Fatalf("Run = %d\nstdout: %s\nstderr: %s", code, stdout.String(), stderr.String())
		}

		assertRecorded(t, into)
	})

	t.Run("blast-radius", func(t *testing.T) {
		e := newAssertEnv(clitest.NewEnv(t))
		blast := blastSnapshot(t)
		e.reads(clitest.SnapshotAt(t, blast.Dir))
		// The policy declares a canary, so the scan must report it:
		// anything else is CANNOT_JUDGE, and the capture would not be
		// what failed.
		clitest.WithScanner(e.Env, clitest.ScriptedScanner{Report: `{"results": [{"packages": [{
		  "package": {"name": "serde_cbor", "version": "0.11.2", "ecosystem": "crates.io"},
		  "vulnerabilities": [{"id": "RUSTSEC-2021-0127", "affected": []}]}]}]}`})

		into := filepath.Join(t.TempDir(), "capture")

		var stdout, stderr bytes.Buffer

		code := e.run(t.Context(), []string{
			"assert", "blast-radius", "--org", "acme", "--policy", blast.Policy, "--vex", blast.vex, "--capture", into,
		}, &stdout, &stderr)
		if code != command.ExitOK {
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

			e := newAssertEnv(clitest.NewEnv(t))
			e.reads(&listedForge{repos: []string{"widget", "site"}})
			tagsWorld(t, e)

			e.ResolveTrustedRoot = func(context.Context, trust.RootPlan) ([]byte, error) {
				t.Error("a trusted root was resolved for a walk with nothing to verify")

				return nil, errUnusedSeam
			}
			e.newTagVerifier = func([]byte, string, string) (assert.TagVerifier, error) {
				t.Error("a verifier was built for a walk with nothing to verify")

				return nil, errUnusedSeam
			}

			policy := tagsPolicy(t, "widget")
			if tt.pop != "" {
				policy = clitest.WritePolicy(t, clitest.WithSections(t, clitest.MustRead(t, policy), tt.pop))
			}

			var stdout, stderr bytes.Buffer

			code := e.run(t.Context(), append([]string{"assert", "tags", "--policy", policy}, tt.scope...), &stdout, &stderr)
			if code != command.ExitOK {
				t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s", code, command.ExitOK, stdout.String(), stderr.String())
			}
		})
	}
}

// TestAssertTagsWithNoSubject: a repository declared off the source
// track gives the walk nothing to judge, and the run says so before it
// asks for a trusted root.
func TestAssertTagsWithNoSubject(t *testing.T) {
	t.Parallel()

	policy := clitest.WritePolicy(t, clitest.WithSections(t, clitest.MustRead(
		t, tagsPolicy(t),
	), `"population": {"repositories": [`+
		`{"repo": "widget", "tracks": ["build"], "reason": "tags nothing itself"}]}`))

	var stdout, stderr bytes.Buffer

	code := newAssertEnv(clitest.NewEnv(t)).run(t.Context(), []string{
		"assert", "tags", "--repo", "acme/widget", "--policy", policy, "--json",
	}, &stdout, &stderr)
	if code != command.ExitBlind || !strings.Contains(stderr.String(), "outside the source track") {
		t.Fatalf("Run = %d, stderr %q — want %d naming the track", code, stderr.String(), command.ExitBlind)
	}

	if !strings.Contains(stdout.String(), "the population could not be enumerated") {
		t.Errorf("the report does not say its population was never learned:\n%s", stdout.String())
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

	_, err := openJournal(path, "tags")

	got := clitest.Ended(t.Context(), err)
	if got.Code != command.ExitUsage {
		t.Fatalf("openJournal = %d, want the usage refusal", got.Code)
	}

	if !strings.Contains(got.Stderr, "stele assert tags:") {
		t.Errorf("stderr = %q, want the refusal to name the target that read the file", got.Stderr)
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
		present := filepath.Join(dir, "present.toml")
		if err := os.WriteFile(present, nil, command.OwnerRW); err != nil {
			t.Fatal(err)
		}

		_, want := verify.LoadTrustAdapter(root)

		_, err := loadStoreInputs(
			newAssertEnv(clitest.NewEnv(t)), baseImagesPolicy(t, present), clitest.NoForge(), root, nil,
		)
		if err == nil || err.Error() != want.Error() {
			t.Fatalf("loadStoreInputs = %v, want %v", err, want)
		}
	})

	t.Run("a pin file that cannot be read refuses", func(t *testing.T) {
		pins := filepath.Join(dir, "pins.txt")
		if err := os.MkdirAll(pins, 0o750); err != nil {
			t.Fatal(err)
		}

		e := newAssertEnv(clitest.NewEnv(t))
		e.proves(attestorBV{})

		_, err := loadStoreInputs(e, baseImagesPolicy(t, pins), clitest.NoForge(), root, overridePins(pins))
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

	e := newAssertEnv(clitest.NewEnv(t))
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
				e, baseImagesPolicy(t, tt.declared), clitest.NoForge(), nil, overridePins(tt.override),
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

	for _, tt := range []struct {
		name string
		args []string
		want basePins
		err  string // empty: accepted
	}{
		{"no delimiter at all", []string{"org-pins"}, basePins{}, `--base-pins "org-pins" is not <scope>=<path>`},
		{"an empty scope", []string{" =/a.toml"}, basePins{}, `--base-pins " =/a.toml" is not <scope>=<path>`},
		{"neither", []string{"="}, basePins{}, `--base-pins "=" is not <scope>=<path>`},
		{"an empty path", []string{"org-pins= "}, basePins{}, `--base-pins "org-pins= " is not <scope>=<path>`},
		{
			"one scope named twice",
			[]string{"org-pins=/a.toml", "org-pins=/b.toml"},
			basePins{"org-pins": "/a.toml"},
			`--base-pins names scope "org-pins" twice — one scope has one pin file`,
		},
		{"two scopes, spaced", []string{" a = /a.toml ", "b=/b.toml"}, basePins{"a": "/a.toml", "b": "/b.toml"}, ""},
		{"a path carrying the delimiter", []string{"org-pins=/od=d/pins.toml"}, basePins{"org-pins": "/od=d/pins.toml"}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, said := basePins{}, ""

			for _, arg := range tt.args {
				if err := got.add(arg); err != nil {
					said = err.Error()
				}
			}

			if said != tt.err || !maps.Equal(got, tt.want) {
				t.Errorf("add = %v, %q, want %v, %q", got, said, tt.want, tt.err)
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

	e := newAssertEnv(clitest.NewEnv(t))
	e.proves(attestorBV{})

	t.Run("a scope the policy never declared", func(t *testing.T) {
		// One name sorts before the declared scope's, and one after.
		for _, name := range []string{"no-such-scope", "zone"} {
			want := `--base-pins names scope "` + name + `", which this policy declares no pin-file scope for`

			_, err := loadStoreInputs(
				e, baseImagesPolicy(t, present), clitest.NoForge(), nil, basePins{name: present},
			)
			if err == nil || err.Error() != want {
				t.Fatalf("loadStoreInputs = %v, want %s", err, want)
			}
		}
	})

	t.Run("a scope that takes no pin file", func(t *testing.T) {
		_, err := loadStoreInputs(e, provenanceScopePolicy(t), clitest.NoForge(), nil,
			basePins{"org-bases": present})
		if err == nil || !strings.Contains(err.Error(), `names scope "org-bases"`) {
			t.Fatalf("loadStoreInputs = %v, want the refusal — a provenance scope reads no pin file", err)
		}
	})

	t.Run("a provenance-only policy needs no pin file at all", func(t *testing.T) {
		in, err := loadStoreInputs(e, provenanceScopePolicy(t), clitest.NoForge(), nil, nil)
		if err != nil || len(in.pinFiles) != 0 {
			t.Fatalf("loadStoreInputs = (%v, %v), want no pin file demanded", in, err)
		}
	})

	t.Run("a policy with no evidence section", func(t *testing.T) {
		undeclared := auditPolicy(t, `{`+clitest.MinimalMembers+`}`)

		in, err := loadStoreInputs(e, undeclared, clitest.NoForge(), nil, nil)
		if err != nil || in.attestor != nil || len(in.pinFiles) != 0 {
			t.Fatalf("loadStoreInputs = (%v, %v), want no attestor and no pin file demanded", in, err)
		}

		want := `--base-pins names scope "zone", which this policy declares no pin-file scope for`

		_, err = loadStoreInputs(e, undeclared, clitest.NoForge(), nil, basePins{"zone": present})
		if err == nil || err.Error() != want {
			t.Fatalf("loadStoreInputs = %v, want %s", err, want)
		}
	})
}

// provenanceScopePolicy loads a policy whose only approval scope is
// the mechanism that reads no committed file.
func provenanceScopePolicy(t *testing.T) *assert.Policy {
	t.Helper()

	content := `{` + clitest.MinimalMembers + `,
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

	_, _, err := loadFullDepth(
		newAssertEnv(clitest.NewEnv(t)), enginePolicy(t), []byte("not a trusted root"), clitest.NoPins{}, false, nil,
	)
	if err == nil {
		t.Fatal("loadFullDepth accepted a root that is not one")
	}
}
