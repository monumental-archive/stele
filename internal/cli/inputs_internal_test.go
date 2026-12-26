// The file-backed inputs, read and refused before anything verifies,
// signs or writes. Every row breaks one input and names the refusal:
// an input read wrong is the failure that produces a confident verdict
// over the wrong bytes.

package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// TestEmitInputRefusals walks the emit verb's file inputs the same
// way, including the trusted-root guard with the real constructor.
func TestEmitInputRefusals(t *testing.T) {
	px := clitest.NewInputs(t)

	notAPolicy := filepath.Join(t.TempDir(), "not-a-policy.json")
	if err := os.WriteFile(notAPolicy, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		args    []string
		want    string
		theReal bool
	}{
		{
			name: "an unreadable policy",
			args: []string{
				"emit", "vsa", "--repo", "acme/widget",
				"--policy", "/no/such/policy.json", "--trusted-root", px.Root,
			},
			want: "policy.json",
		},
		{
			name: "a policy that is not one",
			args: []string{"emit", "vsa", "--repo", "acme/widget", "--policy", notAPolicy, "--trusted-root", px.Root},
			want: "policy",
		},
		{
			name: "an unreadable trusted root",
			args: []string{
				"emit", "vsa", "--repo", "acme/widget", "--policy", px.Policy,
				"--trusted-root", "/no/such/root.json",
			},
			want: "root.json",
		},
		{
			name: "a trusted root that is not one",
			args: []string{
				"emit", "vsa", "--repo", "acme/widget", "--policy", px.Policy, "--trusted-root", px.Root,
			},
			want: "trusted root", theReal: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEmitTestEnv(t)
			if !tc.theReal {
				e = scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
			}

			var stdout, stderr bytes.Buffer

			if code := e.run(t.Context(), tc.args, &stdout, &stderr); code != command.ExitUsage {
				t.Fatalf("Run = %d, want %d\nstderr: %s", code, command.ExitUsage, stderr.String())
			}

			if !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("stderr = %q, want it to name %q", stderr.String(), tc.want)
			}
		})
	}
}

// TestEmitChainUnwritableStaging: cosign reads and writes through a
// staging directory, so a run that cannot make one must refuse before
// anything is signed — never sign into a path that does not exist.
func TestEmitChainUnwritableStaging(t *testing.T) {
	e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
	e.emitsChain(t, &fakeEmitGit{notes: map[string][]byte{}}, nil)

	px := emitFiles(t)

	// TMPDIR is where MkdirTemp looks; a path that is not there makes
	// the staging directory impossible.
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "absent"))

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), chainArgs(px), &stdout, &stderr)
	if code != command.ExitRefused || !strings.Contains(stderr.String(), "staging directory") {
		t.Fatalf("Run = %d, stderr %q — want the staging refusal", code, stderr.String())
	}
}

// TestEmitStreamGuards sweeps the emit verb's writes: a passing chain
// emission, a refused one, and the usage refusals.
func TestEmitStreamGuards(t *testing.T) {
	t.Run("a passing chain emission", func(t *testing.T) {
		e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})

		g := &fakeEmitGit{notes: map[string][]byte{}}
		e.emitsChain(t, g, nil)

		px := emitFiles(t)

		// A genesis emission appends a note, and a second genesis over
		// the same history is refused by design — so each attempt gets
		// a fresh history.
		clitest.Sweep(t, func(stdout, stderr io.Writer) int {
			g.notes = map[string][]byte{}

			return e.run(t.Context(), chainArgs(px), stdout, stderr)
		})
	})

	t.Run("a refused chain emission", func(t *testing.T) {
		e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
		e.emitsChain(t, nil, errors.New("not a repository"))

		px := emitFiles(t)
		e.sweep(t, chainArgs(px))
	})

	t.Run("a usage refusal", func(t *testing.T) {
		e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
		e.sweep(t, []string{"emit", "vsa", "--repo", "solo"})
	})
}

// TestDeriveVersionPrereleaseBase: a namespace whose latest release is
// a prerelease has no base to measure a bump from — the refusal names
// it rather than inventing one.
func TestDeriveVersionPrereleaseBase(t *testing.T) {
	hist := releaseHistory()
	hist.tags = []string{"v1.0.0-rc.1"}
	e := newDeriveTestEnv(t)
	withHistory(e, hist, nil)

	var stdout, stderr bytes.Buffer

	code := runDeriveIn(t, e, []string{"version", "--git-dir", "."}, &stdout, &stderr)
	if code != command.ExitRefused || !strings.Contains(stderr.String(), "prerelease") {
		t.Fatalf("derive = %d, stderr %q — want the prerelease refusal", code, stderr.String())
	}
}

// TestDeriveStreamGuardsOverAFailingHistory sweeps the two derive
// modes' refusal writes, which only exist once the derivation itself
// has failed.
func TestDeriveStreamGuardsOverAFailingHistory(t *testing.T) {
	t.Run("version", func(t *testing.T) {
		hist := releaseHistory()
		hist.tagsErr = errors.New("git said no")
		e := newDeriveTestEnv(t)
		withHistory(e, hist, nil)
		e.sweep(t, []string{"derive", "version", "--git-dir", "."})
	})

	t.Run("notes", func(t *testing.T) {
		hist := releaseHistory()
		hist.tagsErr = errors.New("git said no")
		e := newDeriveTestEnv(t)
		withHistory(e, hist, nil)
		e.sweep(t, []string{"derive", "notes", "--git-dir", "."})
	})

	t.Run("a passing notes render", func(t *testing.T) {
		e := newDeriveTestEnv(t)
		withHistory(e, releaseHistory(), nil)
		e.sweep(t, []string{"derive", "notes", "--git-dir", "."})
	})

	t.Run("a passing version derivation", func(t *testing.T) {
		e := newDeriveTestEnv(t)
		withHistory(e, releaseHistory(), nil)
		e.sweep(t, []string{"derive", "version", "--git-dir", "."})
	})
}

// TestNotesRenderRefusals walks the notes mode's own guards: an ordering the
// groups contradict, a release date the history cannot supply, and a
// changelog path that cannot be written.
func TestNotesRenderRefusals(t *testing.T) {
	t.Run("an ordering that names a heading twice", func(t *testing.T) {
		got := runNotes(t, releaseHistory(), "--group-order", "Added,Added")
		if got.code != command.ExitRefused || !strings.Contains(got.stderr, "ordered twice") {
			t.Fatalf("code = %d, stderr %q — want the ordering refusal", got.code, got.stderr)
		}
	})

	t.Run("a history that cannot date the release", func(t *testing.T) {
		hist := releaseHistory()
		hist.timeErr = errors.New("no committer date")

		got := runNotes(t, hist)
		if got.code != command.ExitRefused || !strings.Contains(got.stderr, "no committer date") {
			t.Fatalf("code = %d, stderr %q — want the date refusal", got.code, got.stderr)
		}
	})

	t.Run("a changelog path that cannot be written", func(t *testing.T) {
		absent := filepath.Join(t.TempDir(), "absent", "CHANGELOG.md")

		got := runNotes(t, releaseHistory(), "--changelog", absent)
		if got.code != command.ExitRefused || !strings.Contains(got.stderr, "CHANGELOG.md") {
			t.Fatalf("code = %d, stderr %q — want the write refusal", got.code, got.stderr)
		}
	})
}

// TestVerifyLevelRefusesAnUndeclaredBranch: the policy names which
// branches carry a level, and level mode over any other ref has
// nothing to compute against — the refusal is the honest answer, never

// TestEmitVSARefusesAnUnnameablePolicy: the VSA must name where a
// stranger reads the policy it was judged against, so a run that
// cannot say refuses rather than emitting a verdict nobody can check.
func TestEmitVSARefusesAnUnnameablePolicy(t *testing.T) {
	w := clitest.NewReleaseWorld(t)
	e := scriptedEmit(t, w.BV, w.Store)

	px := clitest.NewInputs(t)
	manifests := w.Manifests(t)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"emit", "vsa",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", clitest.ReleaseTag,
		"--subjects", manifests.Subjects, "--sboms", manifests.SBOMs,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
	}, &stdout, &stderr)
	if code != command.ExitRefused || !strings.Contains(stderr.String(), "predicate") {
		t.Fatalf("Run = %d, stderr %q — want the predicate refusal", code, stderr.String())
	}
}

// TestLoaderStreamGuards sweeps the three input loaders' own refusal
// writes: each reports a malformed committed file, and each has its own
// stream guard.
func TestLoaderStreamGuards(t *testing.T) {
	t.Run("a malformed debt file", func(t *testing.T) {
		policyPath := evidenceSnapshot(t).Policy

		debt := filepath.Join(t.TempDir(), "debt.txt")
		if err := os.WriteFile(debt, []byte("no parentheses here\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		newAssertEnv(clitest.NewEnv(t)).sweep(t, []string{
			"assert", "evidence", "--org", "acme", "--policy", policyPath, "--debt", debt,
		})
	})

	t.Run("a vex path that is not a directory", func(t *testing.T) {
		policyPath := blastSnapshot(t).Policy

		notADir := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}

		newAssertEnv(clitest.NewEnv(t)).sweep(t, []string{
			"assert", "blast-radius", "--org", "acme", "--policy", policyPath, "--vex", notADir,
		})
	})

	t.Run("signatures owed with no trusted root", func(t *testing.T) {
		policyPath := tagsPolicy(t)

		newAssertEnv(clitest.NewEnv(t)).sweep(t, []string{"assert", "tags", "--repo", "acme/widget", "--policy", policyPath})
	})
}

// TestDeriveSBOMStreamGuards sweeps the sbom mode's refusal write,
// which exists only once the derivation itself has failed.
func TestDeriveSBOMStreamGuards(t *testing.T) {
	notABinary := filepath.Join(t.TempDir(), "not-a-binary")
	if err := os.WriteFile(notABinary, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	newDeriveTestEnv(t).sweep(t, []string{"derive", "sbom", notABinary})
}
