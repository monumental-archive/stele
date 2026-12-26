package cli

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
)

// verifySaid is a golden of this command.
func verifySaid(name string) string { return filepath.Join("testdata", "verify-said", name+".golden") }

// TestVerifySaysWhatItVerified holds what a run says, whole, for the
// modes that judge a release.
func TestVerifySaysWhatItVerified(t *testing.T) {
	t.Parallel()

	t.Run("vsa", func(t *testing.T) {
		t.Parallel()

		px := files(t)
		e := scriptedVerify(t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{})

		clitest.Said(t, e.ran(t, []string{
			"verify", "vsa", "--policy", px.policy, "--trusted-root", px.root,
			"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.subjects,
			"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
		}), verifySaid("vsa"))
	})

	t.Run("source-vsa", func(t *testing.T) {
		t.Parallel()

		w := newSourceWorld(t)
		w.build(t)

		clitest.Said(t, w.verifySource(t, w.publishedVerdict(t, relTag), relTag).Ran, verifySaid("source-vsa"),
			w.commit, "COMMIT", w.commit[:12], "COMMIT")
	})
}

// TestVerifyReproSaysWhatItCompared: the class a manifest cannot answer
// for is said and not inferred, and so is one a rehearsal did not
// compare. Each write of either is held, the document's run included.
func TestVerifyReproSaysWhatItCompared(t *testing.T) {
	t.Parallel()

	built := reproManifests(t, digestA+"  lab-x86_64-linux.tar.gz\n", digestB+"  lab-x86_64-linux.tar.gz\n")
	unmet := []string{
		"verify", "repro", "--repo", "acme/lab", "--tag", "v0.26.0", "--released", built.released,
		"--rebuilt", built.rebuilt, "--policy", reproPolicy(t), "--class", "go-binary",
	}
	rehearsed := newBuilds(t, "go-binary,oci-image").
		manifests(t, "go-binary", preDigestA+"  w.tar.gz\n", preDigestB+"  w.tar.gz\n").args
	rehearsed = append(rehearsed, "--rehearsal")

	for name, args := range map[string][]string{"repro-unmet-class": unmet, "repro-rehearsal": rehearsed} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			e := newVerifyEnv(clitest.NewEnv(t))
			clitest.Said(t, e.ran(t, args), verifySaid(name))
			e.sweep(t, append(args, "--json"))
		})
	}
}

// TestVerifyReproNamesTheManifestItCouldNotRead: which of the two, and
// what an untyped one needs beside it.
func TestVerifyReproNamesTheManifestItCouldNotRead(t *testing.T) {
	t.Parallel()

	built := reproManifests(t, digestA+"  a\n", digestA+"  a\n")
	coords := []string{"verify", "repro", "--repo", "a/b", "--tag", "v1"}

	for name, args := range map[string][]string{
		"repro-no-released": {"--released", "/no/such", "--rebuilt", built.rebuilt, "--policy", reproPolicy(t)},
		"repro-no-rebuilt":  {"--released", built.released, "--rebuilt", "/no/such", "--policy", reproPolicy(t)},
		"repro-untyped":     {"--released", built.released, "--rebuilt", built.rebuilt},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			clitest.Said(t, newVerifyEnv(clitest.NewEnv(t)).ran(t, append(slices.Clip(coords), args...)),
				verifySaid(name))
		})
	}
}

// TestVerifyBaseSaysWhyItCouldNotJudge: a base whose approval, or whose
// upstream provenance, could not be read is said once, and a base that
// was read and not approved is never called approved.
func TestVerifyBaseSaysWhyItCouldNotJudge(t *testing.T) {
	t.Parallel()

	blind, unapproved := servedBy(t, forbiddingForge{}), servedBy(t, clitest.NoForge())
	withVerifier(blind.Env, attestorBV{})
	withVerifier(unapproved.Env, attestorBV{})

	unread := newVerifyEnv(clitest.NewEnv(t))
	unread.states(statementsFor(nil, errors.New("connection refused")))

	root := tempFile(t, "root.json", `{"any": "bytes — the seam swallows them"}`)

	for name, tt := range map[string]struct {
		e    *verifyEnv
		args []string
	}{
		"base-store-unread":    {blind, refArgs(latestRef)},
		"base-registry-unread": {unread, refArgs(pgBaseRef)},
		"base-unapproved":      {unapproved, refArgs("ghcr.io/monumental-archive/lab-pg:0.28.4-pg18-artifact")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			clitest.Said(t, runBase(t, tt.e, basePolicy(), append(tt.args, "--trusted-root", root)...), verifySaid(name))
		})
	}
}
