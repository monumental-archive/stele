package verifycmd

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/oci"
)

// verifySaid is a golden of this command.
func verifySaid(name string) string { return filepath.Join("testdata", "verify-said", name+".golden") }

// TestVerifySaysWhatItVerified holds what a run says, whole, for the
// modes that judge a release.
func TestVerifySaysWhatItVerified(t *testing.T) {
	t.Parallel()

	t.Run("vsa", func(t *testing.T) {
		t.Parallel()

		px := clitest.NewInputs(t)
		e := scriptedVerify(t, clitest.ScriptedBV{Payload: []byte(vsaStatement)}, clitest.ScriptedStore{})

		clitest.Said(t, e.ran(t, []string{
			"verify", "vsa", "--policy", px.Policy, "--trusted-root", px.Root,
			"--repo", "acme/widget", "--tag", "v1.2.3", "--subjects", px.Subjects,
			"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
		}), verifySaid("vsa"))
	})

	t.Run("source-vsa", func(t *testing.T) {
		t.Parallel()

		w := publish(t, "v1.2.3")

		clitest.Said(t, w.verify(t, verdictPolicy(t), "v1.2.3"), verifySaid("source-vsa"),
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
		manifests(t, preDigestA+"  w.tar.gz\n", preDigestB+"  w.tar.gz\n").args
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
	blind.proves(clitest.ScriptedBV{})
	unapproved.proves(clitest.ScriptedBV{})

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

// said is one command line, the environment it runs in, and what differs
// in what it says from run to run.
type said struct {
	e     *verifyEnv
	args  []string
	swaps []string
}

// holdSaid holds each run whole to the golden of its name.
func holdSaid(t *testing.T, rows map[string]said) {
	t.Helper()

	for name, tt := range rows {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			clitest.Said(t, tt.e.ran(t, append([]string{"verify"}, tt.args...)), verifySaid(name), tt.swaps...)
		})
	}
}

// TestVerifyReproReports: the document states the population the verdict
// is over, how the release typed it, and what of the request was not met.
func TestVerifyReproReports(t *testing.T) {
	t.Parallel()

	const (
		linux, mac = "x86_64-linux", "aarch64-darwin"
		// A class whose name sorts after the words a scope is told from.
		class = "zig-binary"
	)

	typed := "\n\t" + classedManifest([]string{class, "oci-image"},
		typedEntry("lab-linux.tar.gz", digestA, "build-subject", class, linux)+", "+
			typedEntry("lab-mac.tar.gz", digestB, "build-subject", class, mac)+", "+
			typedEntry("lab.image", digestC, "build-subject", "oci-image", "amd64")+", "+
			typedEntry("lab.spdx.json", digestD, "evidence", "", ""))
	untyped := digestA + "  lab-linux.tar.gz\n" + digestD + "  lab.spdx.json\n"

	repro := func(released, rebuilt string, extra ...string) said {
		built := reproManifests(t, released, rebuilt)

		return said{e: newVerifyEnv(clitest.NewEnv(t)), args: append([]string{
			"repro", "--json", "--repo", "acme/lab", "--tag", "v0.26.0", "--released", built.released,
			"--rebuilt", built.rebuilt, "--policy", reproPolicy(t),
		}, extra...)}
	}

	holdSaid(t, map[string]said{
		"repro-report": repro(typed,
			digestA+"  lab-linux.tar.gz\n"+digestA+"  lab-mac.tar.gz\n"+digestC+"  lab.image\n"),
		"repro-report-class": repro(typed,
			digestA+"  lab-linux.tar.gz\n"+digestB+"  lab-mac.tar.gz\n", "--class", class),
		"repro-report-targets": repro(typed,
			digestA+"  lab-linux.tar.gz\n", "--class", class, "--targets", linux+",riscv64"),
		"repro-report-release-targets": repro(typed, digestA+"  lab-linux.tar.gz\n", "--targets", linux),
		"repro-report-untyped":         repro(untyped, digestA+"  lab-linux.tar.gz\n"),
		"repro-report-untyped-targets": repro(untyped,
			digestA+"  lab-linux.tar.gz\n", "--class", "go-binary", "--targets", linux),
		"repro-report-no-class": repro(typed, "", "--class", "go-binary"),
	})
}

// TestVerifyPreReleaseReproReports: the document of the pre-release form,
// with a class a rehearsal did not compare and without one.
func TestVerifyPreReleaseReproReports(t *testing.T) {
	t.Parallel()

	same := preDigestA + "  w.tar.gz\n"
	build := func(classes, rebuilt string, extra ...string) said {
		b := newBuilds(t, classes).manifests(t, same, rebuilt)

		return said{e: newVerifyEnv(clitest.NewEnv(t)), args: append(b.args[1:], append(extra, "--json")...)}
	}

	holdSaid(t, map[string]said{
		"prerelease-report":           build("go-binary", same),
		"prerelease-report-rehearsal": build("go-binary,oci-image", preDigestB+"  w.tar.gz\n", "--rehearsal"),
	})
}

// TestVerifyReports: each mode's document says what was under test, what
// was trusted and what was proved, or why nothing was.
func TestVerifyReports(t *testing.T) {
	t.Parallel()

	px := clitest.NewInputs(t)
	torn := scriptedVerify(t, clitest.ScriptedBV{}, clitest.ScriptedStore{Err: errors.New("store torn")})
	coords := []string{
		"--json", "--policy", px.Policy, "--trusted-root", px.Root, "--repo", "acme/widget", "--tag", "v1.2.3",
		"--signer-digest", clitest.SignerPin, "--machinery-digest", clitest.MachineryPin, "--subjects", px.Subjects,
	}
	swaps := []string{px.Root, "ROOT"}

	world := clitest.NewReleaseWorld()
	manifests := world.Manifests(t)

	w := publish(t, "v1.2.3", "v9.9.9")
	source := w.env(t)
	sourced := []string{
		"source-vsa", "--json", "--policy", verdictPolicy(t), "--trusted-root", px.Root, "--repo", "acme/widget",
		"--git-dir", w.repo.Dir, "--machinery-digest", clitest.MachineryPin,
	}

	unfounded := clitest.NewSourceRepo(t)
	unfounded.Commit("one")

	walk := func(dir string) []string {
		return []string{
			"chain", "--json", "--policy", px.Policy, "--trusted-root", px.Root, "--repo", "acme/widget", "--git-dir", dir,
		}
	}

	holdSaid(t, map[string]said{
		"release-report": {
			e: scriptedVerify(t, world.BV, world.Store), swaps: swaps, args: []string{
				"release", "--json", "--policy", px.Policy, "--trusted-root", px.Root, "--repo", "acme/widget",
				"--tag", clitest.ReleaseTag, "--signer-digest", clitest.SignerPin, "--machinery-digest", clitest.MachineryPin,
				"--subjects", manifests.Subjects, "--sboms", manifests.SBOMs,
			},
		},
		"release-report-refused": {
			e: torn, args: append(append([]string{"release"}, coords...), "--sboms", px.Subjects), swaps: swaps,
		},
		"vsa-report-refused": {e: torn, args: append([]string{"vsa"}, coords...), swaps: swaps},
		"source-vsa-report": {
			e: source, args: append(slices.Clone(sourced), "--tag", "v1.2.3"),
			swaps: append(slices.Clone(swaps), w.commit, "COMMIT", w.commit[:12], "COMMIT"),
		},
		"source-vsa-report-refused": {e: source, args: append(slices.Clone(sourced), "--tag", "v9.9.9"), swaps: swaps},
		"chain-report": {
			e: source, args: walk(w.repo.Dir), swaps: append(slices.Clone(swaps), w.commit[:12], "COMMIT"),
		},
		"chain-report-refused": {e: source, args: walk(unfounded.Dir), swaps: swaps},
	})
}

// TestVerifyReleaseDerivesWhatItWasNotGiven: a release run given its name
// alone states each input it read before it verifies against them, and
// one that cannot read them verifies nothing.
func TestVerifyReleaseDerivesWhatItWasNotGiven(t *testing.T) {
	t.Parallel()

	release := func(w *derivedWorld) said {
		return said{e: w.env(t, clitest.ScriptedBV{}), args: []string{
			"release", "--policy", w.policy, "--trusted-root", w.root, "--repo", "acme/widget", "--tag", "v1.0.0",
		}}
	}

	holdSaid(t, map[string]said{
		"release-derived": release(stageShipped(t)), "release-underived": release(stageDerived(t, nil, nil)),
	})
}

// TestVerifyBaseReports: the document names each upstream image whose
// provenance was proved with every source it states, and one that was
// not proved with none.
func TestVerifyBaseReports(t *testing.T) {
	t.Parallel()

	other := strings.Replace(pgUpstreamURI, "9becbc9d", "aaaabbbb", 1)
	base := func(uris ...string) said {
		var platforms []oci.PlatformStatements
		for i, uri := range uris {
			platforms = append(platforms, upstreamPlatforms(uri)[i])
		}

		e := newVerifyEnv(clitest.NewEnv(t))
		e.states(statementsFor(platforms))

		return said{e: e, args: append([]string{
			"base", "--json", "--policy", tempFile(t, "policy.json", basePolicy()),
		}, refArgs(pgBaseRef)...)}
	}

	holdSaid(t, map[string]said{
		"base-report":              base(pgUpstreamURI, other),
		"base-report-one-platform": base(pgUpstreamURI),
		"base-report-refused":      base("https://github.com/acme/postgres.git#9becbc9d:14/bookworm"),
	})
}

// TestAWrongVerifyFlagIsOneLine: a flag no mode has ends the run at the
// refusal, before any input is asked for.
func TestAWrongVerifyFlagIsOneLine(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{
		modeRelease, modeVSA, modeSourceVSA, modeChain, modeRepro, modeBase, modePolicy,
	} {
		got := newVerifyEnv(clitest.NewEnv(t)).ran(t, []string{"verify", mode, "--conjure"})
		want := "stele verify " + mode + ": flag provided but not defined: -conjure\n"

		if got.Code != command.ExitUsage || got.Stdout != "" || got.Stderr != want {
			t.Errorf("%s ended %+v, want %q", mode, got, want)
		}
	}
}
