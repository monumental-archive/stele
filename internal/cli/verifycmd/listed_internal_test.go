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

// releaseArgs is `verify release` for the release world under a policy
// that declares no decision, with extra flags after it.
func releaseArgs(t *testing.T, policyAt string, extra ...string) []string {
	t.Helper()

	return append([]string{
		"verify", "release", "--policy", policyAt, "--trusted-root", clitest.NewInputs(t).Root,
		"--repo", "acme/widget", "--tag", clitest.ReleaseTag,
		"--signer-digest", clitest.SignerPin, "--machinery-digest", clitest.MachineryPin,
	}, extra...)
}

// claimingPolicy is undecidedPolicy with build.artifacts beside it.
func claimingPolicy(t *testing.T, artifacts string) string {
	t.Helper()

	return clitest.WritePolicy(t, strings.Replace(clitest.MustRead(t, undecidedPolicy(t)),
		`"refs": `, `"artifacts": `+artifacts+`, "refs": `, 1))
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
			name: "every artifact the forge lists", policy: undecidedPolicy,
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
			name: "an asset that cannot be read", policy: undecidedPolicy, lose: "app.tar.gz",
			want: "verify: asset app.tar.gz of acme/widget@v1.2.3 could not be read: ",
		},
		{
			name: "an artifact nothing attests", policy: undecidedPolicy, script: true,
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

// TestVerifyReleaseTakesItsDecisionsCandidatesFromTheListing: with a
// decision declared and no manifest, the inventories the forge lists are
// its candidates, and no plan is claimed for them.
func TestVerifyReleaseTakesItsDecisionsCandidatesFromTheListing(t *testing.T) {
	w := clitest.NewReleaseWorld()
	e := scriptedVerify(t, w.BV, w.Store)
	listedRelease(t, e, map[string][]byte{
		"app.tar.gz": []byte("app bytes"), "app.spdx.json": []byte(`{"spdxVersion": "SPDX-2.3"}`),
	}, "")

	va, err := parseVerifyArgs(t.Context(), e, modeRelease,
		releaseArgs(t, clitest.WritePolicy(t, clitest.Policy))[2:])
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

	if !slices.Equal(got, []string{"app.tar.gz", "app.spdx.json"}) || va.inventoryList != nil {
		t.Errorf("subjects then candidates = %q, plan %v, want the artifact, the inventory and no plan",
			got, va.inventoryList)
	}
}
