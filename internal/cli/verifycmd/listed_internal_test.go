// `verify release` over a release that states no manifest: what it holds
// is what the forge lists, or what of it the policy says its build claims.

package verifycmd

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh/ghtest"
	"github.com/monumental-archive/stele/internal/verify"
)

// listedRelease records a forge that lists these files of the release
// world, and hands it to e. lost, where it is set, is a file whose bytes
// the forge will not serve.
func listedRelease(t *testing.T, e *verifyEnv, files map[string][]byte, lost string) {
	t.Helper()

	const release = "acme/widget/releases/" + clitest.ReleaseTag + "/"

	names := slices.Sorted(maps.Keys(files))
	tree := map[string]string{release + "assets.json": string(clitest.MustMarshal(t, ghtest.Listing(names, files)))}

	for name, content := range files {
		if name != lost {
			tree[release+"heads/512/"+name] = string(ghtest.Head(content, 512))
			tree[release+"assets/"+name] = string(content)
		}
	}

	dir := t.TempDir()
	clitest.WriteTree(t, dir, tree)
	e.reads(clitest.SnapshotAt(t, dir))
}

// worldFiles are the release world's two artifacts and a checksum file of
// them, and, where script is set, an install script nothing attests.
func worldFiles(w *clitest.ReleaseWorld, script bool) map[string][]byte {
	files := map[string][]byte{
		"app.tar.gz": []byte("app bytes"), "app.spdx.json": []byte("sbom bytes"),
		"SHASUMS256.txt": []byte(w.AppSHA + "  app.tar.gz\n" + w.SBOMSHA + "  app.spdx.json\n"),
	}

	if script {
		files["install.sh"] = []byte("#!/bin/sh\n")
	}

	return files
}

// releaseArgs is `verify release` for the release world under the policy
// given, its pins stated.
func releaseArgs(t *testing.T, policyAt string) []string {
	t.Helper()

	return []string{
		"verify", "release", "--policy", policyAt, "--trusted-root", clitest.NewInputs(t).Root,
		"--repo", "acme/widget", "--tag", clitest.ReleaseTag,
		"--signer-digest", clitest.SignerPin, "--machinery-digest", clitest.MachineryPin,
	}
}

// undecided is the policy of a release no decision covers.
func undecided(t *testing.T) string { t.Helper(); return clitest.UndecidedPolicy(t) }

// claimingPolicy is the undecided policy with build.artifacts beside it.
func claimingPolicy(t *testing.T, artifacts string) string {
	t.Helper()

	return clitest.WritePolicy(t, strings.Replace(clitest.MustRead(t, clitest.UndecidedPolicy(t)),
		`"refs":`, `"artifacts": `+artifacts+`, "refs":`, 1))
}

// TestVerifyReleaseReadsAReleaseWithNoManifest: a policy that says nothing
// of how a release states its contents holds it to what the forge lists.
// The closing line and the report both say whose list that was.
func TestVerifyReleaseReadsAReleaseWithNoManifest(t *testing.T) {
	const opened = "verify: release acme/widget@" + clitest.ReleaseTag + ": source revision " + clitest.ReleaseRev +
		", 1 provenance attestation(s) opened over "

	for _, tt := range []struct {
		name     string
		policy   func(t *testing.T) string
		script   bool
		given    bool
		closing  string
		subjects string
		size     int
	}{
		{
			name: "every artifact the forge lists", policy: undecided,
			closing: "2 subject(s), every artifact the forge lists\n", subjects: "listing", size: 2,
		},
		{
			name: "the artifacts the build claims", script: true,
			policy:   func(t *testing.T) string { t.Helper(); return claimingPolicy(t, `["app.*"]`) },
			closing:  "2 subject(s), the artifacts build.artifacts names; 1 other artifact(s) not judged\n",
			subjects: "declared", size: 2,
		},
		{
			name: "the caller's own list, whatever the build claims", script: true, given: true,
			policy:  func(t *testing.T) string { t.Helper(); return claimingPolicy(t, `["app.spdx.json"]`) },
			closing: "2 subject(s), the subjects --subjects names\n", subjects: "given", size: 2,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := clitest.NewReleaseWorld()
			e := scriptedVerify(t, w.BV, w.Store)
			listedRelease(t, e, worldFiles(w, tt.script), "")

			args := releaseArgs(t, tt.policy(t))
			if tt.given {
				args = append(args, "--subjects", w.Manifests(t).Subjects)
			}

			got := e.ran(t, args)
			if got.Code != command.ExitOK || !strings.HasSuffix(got.Stdout, opened+tt.closing) {
				t.Fatalf("%+v, want a pass ending %q", got, opened+tt.closing)
			}

			doc := clitest.DecodeReport(t, e.ran(t, append(args, "--json")).Stdout)
			if factOf(doc, "coverage") != "listed" || factOf(doc, "subjects") != tt.subjects ||
				*doc.Population.Size != tt.size {
				t.Errorf("coverage %q, subjects %q over %d, want listed, %q over %d",
					factOf(doc, "coverage"), factOf(doc, "subjects"), *doc.Population.Size, tt.subjects, tt.size)
			}
		})
	}
}

// TestVerifyReleaseHoldsAManifestExactly: a policy that says how a release
// states its contents has the release's own manifest read, and nothing
// listed.
func TestVerifyReleaseHoldsAManifestExactly(t *testing.T) {
	const signer = "https://github.com/acme/signer/.github/workflows/sign.yml@" + clitest.RecordedSigner

	staged := stageDerived(t, fixedTags{sha: clitest.ReleaseRev}, nil)
	doc := clitest.PolicyObject(t, clitest.MustRead(t, staged.policy))
	doc["trust"] = clitest.PolicyObject(t, clitest.MustRead(t, undecided(t)))["trust"]

	raw := []byte(`{"prepared": "the recorded release's"}`)
	bv := clitest.NewReleaseWorld().BV
	prov := *bv.ByRaw[`{"prepared": "provenance"}`]
	prov.Raw, prov.SAN, prov.Digests = raw, signer, map[string]bool{clitest.RecordedSHA: true}
	prov.Extensions.BuildSignerDigest = clitest.RecordedSigner
	prov.Extensions.BuildConfigURI = strings.ReplaceAll(prov.Extensions.BuildConfigURI, clitest.ReleaseTag, "v1.0.0")

	stmt := clitest.PolicyObject(t, strings.NewReplacer(clitest.ReleaseTag, "v1.0.0", clitest.SignerPin,
		clitest.RecordedSigner).Replace(string(prov.Statement)))
	stmt["subject"] = []any{
		map[string]any{"name": "app.tar.gz", "digest": map[string]any{"sha256": clitest.RecordedSHA}},
	}
	prov.Statement = clitest.MustMarshal(t, stmt)
	bv.ByRaw[string(raw)] = &prov

	e := staged.env(t, bv)
	e.NewStore = func(bool) verify.Store {
		return clitest.MapStore{clitest.RecordedSHA: {{URI: "https://store.example/prov", Bundle: raw}}}
	}

	args := []string{
		"verify", "release", "--policy", clitest.WritePolicy(t, string(clitest.MustMarshal(t, doc))),
		"--trusted-root", staged.root, "--repo", "acme/widget", "--tag", "v1.0.0",
	}

	got := e.ran(t, args)
	if got.Code != command.ExitOK ||
		!strings.HasSuffix(got.Stdout, "opened over 1 subject(s), the release's manifest exactly\n") {
		t.Fatalf("%+v, want the manifest's one subject, exactly", got)
	}

	rep := clitest.DecodeReport(t, e.ran(t, append(args, "--json")).Stdout)
	if factOf(rep, "coverage") != "exact" || factOf(rep, "subjects") != "manifest" {
		t.Errorf("coverage %q, subjects %q, want exact and manifest", factOf(rep, "coverage"), factOf(rep, "subjects"))
	}
}

// TestVerifyReleaseWithNoManifestRefusals: a list the forge could not give
// whole, and a claim that names nothing, are no list to verify.
func TestVerifyReleaseWithNoManifestRefusals(t *testing.T) {
	for _, tt := range []struct {
		name   string
		policy func(t *testing.T) string
		script bool
		lose   string
		want   string
	}{
		{
			name: "an asset that cannot be read", policy: undecided, lose: "app.tar.gz",
			want: "verify: asset app.tar.gz of acme/widget@v1.2.3 could not be read: ",
		},
		{
			name: "an artifact nothing attests", policy: undecided, script: true,
			want: "verify: install.sh: no verified provenance covers this subject\n",
		},
		{
			name:   "a claim that names no asset",
			policy: func(t *testing.T) string { t.Helper(); return claimingPolicy(t, `["{repo}-{tag}-*"]`) },
			want:   "verify: build.artifacts entry widget-v1.2.3-* names no asset of acme/widget@v1.2.3\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := clitest.NewReleaseWorld()
			e := scriptedVerify(t, w.BV, w.Store)
			listedRelease(t, e, worldFiles(w, tt.script), tt.lose)

			got := e.ran(t, releaseArgs(t, tt.policy(t)))
			if got.Code != command.ExitRefused || !strings.HasPrefix(got.Stderr, tt.want) {
				t.Errorf("%+v, want %q", got, tt.want)
			}
		})
	}
}

// TestVerifyReleaseOverNoArtifact: a release that holds documents alone,
// or nothing, is refused for that and never passed over nothing.
func TestVerifyReleaseOverNoArtifact(t *testing.T) {
	for name, files := range map[string]map[string][]byte{
		"no asset": {}, "documents alone": {"sbom.json": []byte(`{"spdxVersion": "SPDX-2.3"}`)},
	} {
		t.Run(name, func(t *testing.T) {
			w := clitest.NewReleaseWorld()
			e := scriptedVerify(t, w.BV, w.Store)
			listedRelease(t, e, files, "")

			const want = "verify: acme/widget@v1.2.3 lists no artifact, so there is nothing to verify\n"
			if got := e.ran(t, releaseArgs(t, undecided(t))); got.Code != command.ExitRefused || got.Stderr != want {
				t.Errorf("%+v, want %q", got, want)
			}
		})
	}
}

// TestVerifyReleaseReadsTheBundleItCarries: a store that holds nothing
// leaves the release's own provenance to prove it, and a caller who gave
// the subjects had no listing read, so nothing is found there.
func TestVerifyReleaseReadsTheBundleItCarries(t *testing.T) {
	w := clitest.NewReleaseWorld()

	// The bundle as a release carries it: a document by its own members,
	// and the one the world's verifier accepts.
	carried := []byte(`{"verificationMaterial": {}, "dsseEnvelope": {"payloadType": "application/vnd.in-toto+json"}}`)
	prov := *w.BV.ByRaw[`{"prepared": "provenance"}`]
	prov.Raw = carried
	w.BV.ByRaw[string(carried)] = &prov

	files := worldFiles(w, false)
	files["provenance.json"] = carried

	e := scriptedVerify(t, w.BV, clitest.ScriptedStore{Err: verify.ErrNothingStored})
	listedRelease(t, e, files, "")

	args := releaseArgs(t, undecided(t))
	if got := e.ran(t, args); got.Code != command.ExitOK ||
		!strings.HasSuffix(got.Stdout, "over 2 subject(s), every artifact the forge lists\n") {
		t.Errorf("%+v, want the release proved by what it carries", got)
	}

	want := "no attestation retrievable: the store holds no attestations for this digest\n"
	if got := e.ran(t, append(args, "--subjects", w.Manifests(t).Subjects)); got.Code != command.ExitRefused ||
		!strings.HasSuffix(got.Stderr, want) {
		t.Errorf("%+v, want %q", got, want)
	}
}

// TestVerifyReleaseTakesItsDecisionsCandidatesFromTheListing: with a
// decision declared and no manifest, the inventories the forge lists are
// its candidates, and no plan is claimed for them. A caller who gave the
// subjects is asked nothing of what else is listed.
func TestVerifyReleaseTakesItsDecisionsCandidatesFromTheListing(t *testing.T) {
	inventory := []byte(`{"spdxVersion": "SPDX-2.3"}`)

	for _, tt := range []struct {
		name  string
		files map[string][]byte
		given bool
		want  []string
	}{
		{
			name: "both derived", files: map[string][]byte{"app.tar.gz": []byte("app"), "app.spdx.json": inventory},
			want: []string{"app.tar.gz", "app.spdx.json"},
		},
		{
			name: "the subjects given", files: map[string][]byte{"other.tar.gz": []byte("o"), "app.spdx.json": inventory},
			given: true, want: []string{"app.tar.gz", "app.spdx.json", "app.spdx.json"},
		},
		{
			name: "the subjects given, and no artifact listed", files: map[string][]byte{"app.spdx.json": inventory},
			given: true, want: []string{"app.tar.gz", "app.spdx.json", "app.spdx.json"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := clitest.NewReleaseWorld()
			e := scriptedVerify(t, w.BV, w.Store)
			listedRelease(t, e, tt.files, "")

			args := releaseArgs(t, clitest.WritePolicy(t, clitest.Policy))[2:]
			if tt.given {
				args = append(args, "--subjects", w.Manifests(t).Subjects)
			}

			va, err := parseVerifyArgs(t.Context(), e, modeRelease, args)
			if err != nil {
				t.Fatal(err)
			}

			if err := va.derive(t.Context(), e, command.NewLatch(t.Output())); err != nil {
				t.Fatal(err)
			}

			var got []string
			for _, s := range slices.Concat(va.contents.Subjects, va.sbomList) {
				got = append(got, s.Name)
			}

			if !slices.Equal(got, tt.want) || va.inventoryList != nil {
				t.Errorf("subjects then candidates = %q, plan %v, want %q and no plan", got, va.inventoryList, tt.want)
			}
		})
	}
}
