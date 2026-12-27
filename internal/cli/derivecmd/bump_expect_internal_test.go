// `derive bump --check --expect / --manifest-dir` (stele#455): a stated
// version judged against one crate's manifest, with no history read.
// Real trees written per test, and no git repository anywhere: the
// history opener is armed to fail, so a run that reached for history
// would refuse.

package derivecmd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// newTree writes files under a fresh directory and returns it.
func newTree(t *testing.T, files map[string]string) string {
	t.Helper()

	dir := t.TempDir()
	clitest.WriteTree(t, dir, files)

	return dir
}

// workspace is a root whose members may state or inherit a version:
// the root carries 2.0.0, the inheriting member takes it, and the
// pinned member states its own.
func workspace(t *testing.T) string {
	t.Helper()

	return newTree(t, map[string]string{
		"Cargo.toml":                 "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.package]\nversion = \"2.0.0\"\n",
		"crates/inherits/Cargo.toml": "[package]\nname = \"inherits\"\nversion.workspace = true\n",
		"crates/pinned/Cargo.toml":   "[package]\nname = \"pinned\"\nversion = \"0.7.1\"\n",
		"crates/nothing/Cargo.toml":  "[package]\nname = \"nothing\"\n",
		"crates/empty/README.md":     "no manifest here\n",
	})
}

// runExpect runs `derive bump` over dir with history armed to refuse:
// nothing on this path may read it.
func runExpect(t *testing.T, dir string, extra ...string) bumpRun {
	t.Helper()

	e := newDeriveTestEnv(t)
	withHistory(e, nil, errors.New("history was read"))

	var outBuf, errBuf bytes.Buffer

	args := append([]string{"bump", "--git-dir", dir}, extra...)
	code := runDeriveIn(t, e, args, &outBuf, &errBuf)

	return bumpRun{code: code, stdout: outBuf.String(), stderr: errBuf.String()}
}

// TestBumpCheckAgainstAStatedVersion is the test stele#455 names: a
// member stating its own version that differs from --expect is refused
// by name, and the same member with the matching version passes — with
// no git repository present. Before this change --expect was an
// unknown flag.
func TestBumpCheckAgainstAStatedVersion(t *testing.T) {
	dir := workspace(t)

	refused := runExpect(t, dir, "--check", "--expect", "0.7.2", "--manifest-dir", "crates/pinned")
	named := `manifest: mirrors do not carry "0.7.2": crates/pinned/Cargo.toml package.version = "0.7.1"`
	if refused.code != command.ExitRefused || !strings.Contains(refused.stderr, named) {
		t.Fatalf("a disagreeing member: code %d\nstderr: %s", refused.code, refused.stderr)
	}

	passed := runExpect(t, dir, "--check", "--expect", "0.7.1", "--manifest-dir", "crates/pinned")
	if passed.code != command.ExitOK || !strings.Contains(passed.stdout, "check=ok") {
		t.Fatalf("an agreeing member: code %d\nstdout: %s\nstderr: %s", passed.code, passed.stdout, passed.stderr)
	}
}

// TestBumpCheckExpectRows: every other row, messages asserted.
func TestBumpCheckExpectRows(t *testing.T) {
	for _, tt := range []struct {
		name string
		dir  func(t *testing.T) string
		args []string
		code int
		says string
	}{
		{
			name: "a member inheriting from the workspace, agreeing",
			dir:  workspace,
			args: []string{"--expect", "2.0.0", "--manifest-dir", "crates/inherits"},
			code: command.ExitOK,
			says: "every judged mirror carries 2.0.0",
		},
		{
			name: "a member inheriting from the workspace, disagreeing",
			dir:  workspace,
			args: []string{"--expect", "2.0.1", "--manifest-dir", "crates/inherits"},
			code: command.ExitRefused,
			says: `Cargo.toml workspace.package.version, inherited by crates/inherits/Cargo.toml = "2.0.0"`,
		},
		{
			name: "a manifest directory with no manifest",
			dir:  workspace,
			args: []string{"--expect", "2.0.0", "--manifest-dir", "crates/empty"},
			code: command.ExitRefused,
			says: "no Cargo.toml at crates/empty — the package to judge is not there",
		},
		{
			name: "a member stating no version at all",
			dir:  workspace,
			args: []string{"--expect", "2.0.0", "--manifest-dir", "crates/nothing"},
			code: command.ExitRefused,
			says: "crates/nothing/Cargo.toml states neither package.version nor version.workspace = true",
		},
		{
			name: "a manifest directory outside the tree",
			dir:  workspace,
			args: []string{"--expect", "2.0.0", "--manifest-dir", "../elsewhere"},
			code: command.ExitRefused,
			says: "../elsewhere is outside the tree",
		},
		{
			name: "--expect that is not a version",
			dir:  workspace,
			args: []string{"--expect", "v2.0.0"},
			code: command.ExitUsage,
			says: `--expect "v2.0.0" is not a version (MAJOR.MINOR.PATCH, no prefix)`,
		},
		{
			name: "--expect without --check",
			dir:  workspace,
			args: []string{"--expect", "2.0.0"},
			code: command.ExitUsage,
			says: "--expect and --manifest-dir judge, so they need --check; a rewrite takes its version from history",
		},
		{
			name: "--manifest-dir without --check",
			dir:  workspace,
			args: []string{"--manifest-dir", "crates/pinned"},
			code: command.ExitUsage,
			says: "--expect and --manifest-dir judge, so they need --check; a rewrite takes its version from history",
		},
		{
			name: "a judged member is named",
			dir:  workspace,
			args: []string{"--expect", "0.7.1", "--manifest-dir", "crates/pinned"},
			code: command.ExitOK,
			says: "kind=cargo-workspace\njudging crates/pinned/Cargo.toml package.version = \"0.7.1\"\n",
		},
		{
			name: "the root's mirrors against --expect, agreeing",
			dir:  func(t *testing.T) string { t.Helper(); return bumpTree(t, "1.4.0") },
			args: []string{"--expect", "1.4.0"},
			code: command.ExitOK,
			says: "every judged mirror carries 1.4.0",
		},
		{
			name: "the root's mirrors against --expect, disagreeing",
			dir:  func(t *testing.T) string { t.Helper(); return bumpTree(t, "1.4.0") },
			args: []string{"--expect", "1.5.0"},
			code: command.ExitRefused,
			says: `mirrors do not carry "1.5.0": Cargo.toml package.version = "1.4.0"`,
		},
		{
			name: "--expect over a tree stating no version",
			dir:  func(t *testing.T) string { t.Helper(); return t.TempDir() },
			args: []string{"--expect", "1.0.0"},
			code: command.ExitRefused,
			says: "--expect 1.0.0, but nothing in this tree states a version to hold it against",
		},
		{
			// The root's mirrors still agree with each other, whatever
			// member is judged.
			name: "a root whose mirrors disagree",
			dir: func(t *testing.T) string {
				t.Helper()

				return newTree(t, map[string]string{
					"Cargo.toml": "[workspace.package]\nversion = \"2.0.0\"\n\n[workspace.dependencies]\n" +
						"core = { path = \"crates/core\", version = \"1.9.0\" }\n",
					"crates/pinned/Cargo.toml": "[package]\nname = \"pinned\"\nversion = \"0.7.1\"\n",
				})
			},
			args: []string{"--expect", "0.7.1", "--manifest-dir", "crates/pinned"},
			code: command.ExitRefused,
			says: "manifest: mirrors disagree",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			args := tt.args
			if !strings.Contains(tt.name, "without --check") {
				args = append([]string{"--check"}, args...)
			}

			r := runExpect(t, tt.dir(t), args...)
			if r.code != tt.code {
				t.Fatalf("code = %d, want %d\nstdout: %s\nstderr: %s", r.code, tt.code, r.stdout, r.stderr)
			}

			if !strings.Contains(r.stdout+r.stderr, tt.says) {
				t.Errorf("output does not say %q\nstdout: %s\nstderr: %s", tt.says, r.stdout, r.stderr)
			}
		})
	}
}

// TestBumpCheckManifestDirWithHistory: --manifest-dir alone judges the
// member against the last release, as today's check judges the root.
func TestBumpCheckManifestDirWithHistory(t *testing.T) {
	// The root's own version is not the one judged: it is held only to
	// agree with the root's other mirrors, never with the release.
	dir := newTree(t, map[string]string{
		"Cargo.toml":               "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.package]\nversion = \"5.0.0\"\n",
		"crates/pinned/Cargo.toml": "[package]\nname = \"pinned\"\nversion = \"0.9.0\"\n",
	})

	r := runBump(t, dir, bumpHistory(), "--check", "--manifest-dir", "crates/pinned")
	if r.code != command.ExitOK || !strings.Contains(r.stdout, "check=ok") {
		t.Fatalf("code %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}

	r = runBump(t, newTree(t, map[string]string{
		"crates/pinned/Cargo.toml": "[package]\nname = \"pinned\"\nversion = \"0.3.0\"\n",
	}), bumpHistory(), "--check", "--manifest-dir", "crates/pinned")
	if r.code != command.ExitRefused || !strings.Contains(r.stderr, `crates/pinned/Cargo.toml package.version = "0.3.0"`) {
		t.Fatalf("code %d\nstderr: %s", r.code, r.stderr)
	}
}

// virtualRoot is a workspace whose root states no version and whose
// members each state their own.
func virtualRoot(t *testing.T) string {
	t.Helper()

	return newTree(t, map[string]string{
		"Cargo.toml":          "[workspace]\nmembers = [\"crates/*\"]\n",
		"crates/a/Cargo.toml": "[package]\nname = \"a\"\nversion = \"0.9.0\"\n",
		"crates/b/Cargo.toml": "[package]\nname = \"b\"\nversion = \"0.3.0\"\n",
	})
}

// TestDeriveBumpManifestDirUnderAVirtualRoot: a member of a virtual
// workspace is judged by its own version (stele#480), against a stated
// version and against the last release.
func TestDeriveBumpManifestDirUnderAVirtualRoot(t *testing.T) {
	const judged = "kind=cargo-virtual-workspace\njudging crates/a/Cargo.toml package.version = \"0.9.0\"\n"

	dir := virtualRoot(t)

	r := runExpect(t, dir, "--check", "--expect", "0.9.0", "--manifest-dir", "crates/a")
	if r.code != command.ExitOK || r.stdout != judged+"check=ok\nevery judged mirror carries 0.9.0\n" {
		t.Errorf("an agreeing member: code %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}

	r = runExpect(t, dir, "--check", "--expect", "0.9.1", "--manifest-dir", "crates/a")
	if r.code != command.ExitRefused ||
		!strings.Contains(r.stderr, `mirrors do not carry "0.9.1": crates/a/Cargo.toml package.version = "0.9.0"`) {
		t.Errorf("a disagreeing member: code %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}

	r = runBump(t, dir, bumpHistory(), "--check", "--manifest-dir", "crates/a")
	if r.code != command.ExitOK || !strings.Contains(r.stdout, judged+"check=ok\nevery mirror carries 0.9.0\n") {
		t.Errorf("a member at the last release: code %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}

	r = runBump(t, dir, bumpHistory(), "--check", "--manifest-dir", "crates/b")
	if r.code != command.ExitRefused || !strings.Contains(r.stderr, `crates/b/Cargo.toml package.version = "0.3.0"`) {
		t.Errorf("a drifted member: code %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
}

// TestVirtualRootHasNoRootVersion: each mode that needs the root's one
// version refuses a virtual workspace, and writes nothing.
func TestVirtualRootHasNoRootVersion(t *testing.T) {
	const (
		refusal = "manifest: a virtual workspace has no root version"
		member  = refusal + "; judge one member with --manifest-dir"
	)

	for _, tt := range []struct {
		name string
		args []string
		says string
	}{
		{name: "a check", args: []string{"bump", "--check"}, says: member},
		{name: "a check against a stated version", args: []string{"bump", "--check", "--expect", "0.9.0"}, says: member},
		{name: "a rewrite", args: []string{"bump"}, says: member},
		{name: "a release plan", args: []string{"release-plan"}, says: refusal},
		{name: "a prepared release plan", args: []string{"release-plan", "--prepare"}, says: refusal},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// The citation is a site a rewrite could still move.
			const citation = "cff-version: 1.2.0\nversion: 0.9.0\ndate-released: 2026-01-01\n"

			dir := virtualRoot(t)
			clitest.WriteTree(t, dir, map[string]string{"CITATION.cff": citation})

			e := newDeriveTestEnv(t)
			withHistory(e, bumpHistory(), nil)

			got := e.ran(t, append([]string{verbDerive, tt.args[0], "--git-dir", dir}, tt.args[1:]...))
			if got.Code != command.ExitRefused || !strings.HasSuffix(got.Stderr, tt.says+"\n") {
				t.Errorf("code = %d, want %d ending in %q\nstdout: %s\nstderr: %s",
					got.Code, command.ExitRefused, tt.says, got.Stdout, got.Stderr)
			}

			after, err := os.ReadFile(filepath.Join(dir, "CITATION.cff"))
			if err != nil || string(after) != citation {
				t.Errorf("CITATION.cff = %q, %v, want it untouched", after, err)
			}
		})
	}
}

// TestBumpSaysWhatItDid: the log lines beside each outcome, which are
// how a reader tells a check that ran from one that had nothing to
// judge.
func TestBumpSaysWhatItDid(t *testing.T) {
	unreleased := bumpHistory()
	unreleased.tags = nil

	quiet := bumpHistory()
	quiet.messages = map[string]string{"c1": "chore: tidy"}

	for _, tt := range []struct {
		name  string
		files map[string]string
		hist  *stubHistory
		args  []string
		code  int
		says  string
	}{
		{
			name: "--check with no mirrors", hist: bumpHistory(), args: []string{"--check"},
			says: "kind=none\ncheck=no-mirrors\nno version mirrors in this tree; nothing to drift\n",
		},
		{
			name: "--check before any release", hist: unreleased, args: []string{"--check"},
			files: mirrors("0.0.1", "0.0.1", "2026-01-01"),
			says: "check=agreement-only\nno release in this namespace yet; mirrors agree with each other, " +
				"which is all there is to check\n",
		},
		{
			name: "--check at the release being cut", hist: bumpHistory(), args: []string{"--check"},
			files: mirrors("0.10.0", "0.10.0", "2026-01-01"),
			says:  "check=pending\nmirrors carry 0.10.0, the release this range calls for; its tag follows\n",
		},
		{
			name: "--check at the last release", hist: bumpHistory(), args: []string{"--check"},
			files: mirrors("0.9.0", "0.9.0", "2026-01-01"),
			says:  "check=ok\nevery mirror carries 0.9.0\n",
		},
		{
			name: "--check over a manifest that does not parse", hist: bumpHistory(), args: []string{"--check"},
			files: map[string]string{"Cargo.toml": "[package\n"}, code: command.ExitRefused,
			says: "manifest: parsing Cargo.toml",
		},
		{
			name: "a rewrite with nothing to release", hist: quiet,
			files: mirrors("0.9.0", "0.9.0", "2026-01-01"),
			says:  "release=false\nnothing to release: no version-bumping commits since 0.9.0\n",
		},
		{
			name: "a rewrite with no mirrors", hist: bumpHistory(),
			says: "no version mirrors in this tree; tags are the only version source\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := runBump(t, newTree(t, tt.files), tt.hist, tt.args...)
			if r.code != tt.code || !strings.Contains(r.stdout+r.stderr, tt.says) {
				t.Errorf("bump = %d, want %d saying %q\nstdout: %s\nstderr: %s", r.code, tt.code, tt.says, r.stdout, r.stderr)
			}
		})
	}
}
