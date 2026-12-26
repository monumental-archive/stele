// How the commands reach files: a directory a flag named is read and
// written inside itself, a file that will not read is reported under the
// flag that named it, and a document that will not land is too
// (stele#595).

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// directoryRead is one command over a directory a flag named: file is
// what it reads there, code how it ends when the read is refused.
type directoryRead struct {
	name    string
	arrange func(t *testing.T, e *command.Env) (args []string, file string)
	code    int
	want    string
}

// directoryReads is a row per command and directory flag whose read
// followed a symlink before the directory was opened as a root.
func directoryReads() []directoryRead {
	return []directoryRead{
		{
			name: "assert advisories --vex", code: command.ExitUsage,
			want: "stele assert advisories: vex decisions (--vex): openat d.openvex.json: " + clitest.Escaped,
			arrange: func(t *testing.T, _ *command.Env) ([]string, string) {
				t.Helper()

				f := advisoryFixture(t, scanConfig+calledFinding, "not_affected")

				return []string{"assert", "advisories", "--scan", f.scan, "--vex", f.vex, "--subject", "."},
					filepath.Join(f.vex, "d.openvex.json")
			},
		},
		{
			name: "assert blast-radius --vex", code: command.ExitUsage,
			want: "stele assert blast-radius: vex decisions (--vex): openat ",
			arrange: func(t *testing.T, e *command.Env) ([]string, string) {
				t.Helper()

				f := blastSnapshot(t)
				withForge(e, clitest.SnapshotAt(t, f.dir))
				clitest.WithScanner(e, clitest.ScriptedScanner{Report: `{"results": [{"packages": [{
				  "package": {"name": "serde_cbor", "version": "0.11.2", "ecosystem": "crates.io"},
				  "vulnerabilities": [{"id": "RUSTSEC-2021-0127", "affected": []}]}]}]}`})

				return []string{"assert", "blast-radius", "--org", "acme", "--policy", f.policy, "--vex", f.vex},
					firstFile(t, f.vex)
			},
		},
		{
			name: "emit enrichment --policy-tree", code: command.ExitRefused,
			want: "the policy tree (--policy-tree): openat mise/mise.lock: " + clitest.Escaped,
			arrange: func(t *testing.T, e *command.Env) ([]string, string) {
				t.Helper()

				w := newEnrWorld(t)
				e.NewForge = w.env.NewForge

				return w.args(), filepath.Join(w.tree, "mise", "mise.lock")
			},
		},
		{
			name: "assert permissions --tree", code: command.ExitUsage,
			want: "the reusable tree (--tree): reading ",
			arrange: func(t *testing.T, _ *command.Env) ([]string, string) {
				t.Helper()

				tree := permissionsCheckout(t, permissionsCLIGrantingCaller)
				callers := permissionsCheckout(t, permissionsCLIGrantingCaller)

				return []string{
						"assert", "permissions", "--policy", tree.policy, "--tree", tree.root, "--callers", callers.root,
					},
					filepath.Join(tree.root, ".github", "workflows", "ci.yml")
			},
		},
		{
			name: "assert permissions --callers", code: command.ExitBlind,
			want: "the callers (--callers): reading ",
			arrange: func(t *testing.T, _ *command.Env) ([]string, string) {
				t.Helper()

				tree := permissionsCheckout(t, permissionsCLIGrantingCaller)
				callers := permissionsCheckout(t, permissionsCLIGrantingCaller)

				return []string{
						"assert", "permissions", "--policy", tree.policy, "--tree", tree.root, "--callers", callers.root,
					},
					filepath.Join(callers.root, ".github", "workflows", "gate.yml")
			},
		},
		{
			name: "assert evidence --snapshot", code: command.ExitBlind,
			want: "gh: snapshot acme/repos.json: openat acme/repos.json: " + clitest.Escaped,
			arrange: func(t *testing.T, _ *command.Env) ([]string, string) {
				t.Helper()

				snap := evidenceSnapshot(t)

				return []string{"assert", "evidence", "--org", "acme", "--policy", snap.policy, "--snapshot", snap.dir},
					filepath.Join(snap.dir, "acme", "repos.json")
			},
		},
		{
			name: "emit manifest --assets-dir", code: command.ExitUsage,
			want: "--assets-dir: statat " + widget + ": " + clitest.Escaped,
			arrange: func(t *testing.T, _ *command.Env) ([]string, string) {
				t.Helper()

				r := theRelease(t)

				return append([]string{"emit"}, r.args("go-binary", "--leg-lines", goBinaryLines(t))...),
					filepath.Join(r.assets, widget)
			},
		},
	}
}

// firstFile is the first file of a directory, by name.
func firstFile(t *testing.T, dir string) string {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	return filepath.Join(dir, entries[0].Name())
}

// TestDirectoryReadsStayInside: a file symlinked out of the directory a
// flag named is refused by the read, though it holds exactly what the
// command accepted when it was inside.
func TestDirectoryReadsStayInside(t *testing.T) {
	t.Parallel()

	for _, tt := range directoryReads() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			clitest.StaysInside(t, func() (func() clitest.Ran, string) {
				e := clitest.NewEnv(t)
				args, file := tt.arrange(t, e)

				return func() clitest.Ran { return ranTree(t, e, args) }, file
			}, tt.code, tt.want)
		})
	}
}

// TestChainAppendReadsNoLinkedFile: the reader takes only regular files,
// so a link file symlinked into the directory is not one of its own.
func TestChainAppendReadsNoLinkedFile(t *testing.T) {
	t.Parallel()

	px, links := files(t), t.TempDir()
	link := "0001-" + strings.Repeat("a", 40) + ".json"
	clitest.WriteTree(t, links, map[string]string{link: "{}"})
	clitest.LinkOut(t, filepath.Join(links, link))

	got := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{}).ran(t, []string{
		"emit", "chain-append", "--policy", px.policy, "--trusted-root", px.root, "--repo", "acme/widget",
		"--git-dir", ".", "--committer", splitCommitter, "--links", links,
	})
	want := "--links: emit: " + link + " in the link directory is not a link file"

	if got.Code == command.ExitOK || !strings.Contains(got.Stderr, want) {
		t.Errorf("%+v, want a refusal carrying %q", got, want)
	}
}

// TestCaptureStaysInside: a capture is not written through a symlink
// that leaves its directory, where no replay would read it back.
func TestCaptureStaysInside(t *testing.T) {
	t.Parallel()

	snap := evidenceSnapshot(t)
	e := newAssertEnv(clitest.NewEnv(t))
	withForge(e.Env, clitest.SnapshotAt(t, snap.dir))

	into, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(into, "acme")); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	args := []string{"assert", "evidence", "--org", "acme", "--policy", snap.policy, "--capture", into}

	code := e.run(t.Context(), args, &stdout, &stderr)
	if code != command.ExitBlind || !strings.Contains(stderr.String(), "gh: capture acme/repos.json: ") ||
		!strings.Contains(stderr.String(), clitest.Escaped) {
		t.Errorf("exit = %d, stderr %q, want %d and the escape refused", code, stderr.String(), command.ExitBlind)
	}

	written, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}

	if len(written) != 0 {
		t.Errorf("the capture wrote %v outside its directory", written)
	}
}

// TestCoveredIsADirectory: --covered is the directory its usage says it
// is. A file in its place is refused, and a symlink to a directory is
// that directory.
func TestCoveredIsADirectory(t *testing.T) {
	t.Parallel()

	file := newDecisionRun(t)
	file.covered = filepath.Join(file.covered, "widget.spdx.json")

	var stdout, stderr bytes.Buffer

	want := "stele emit decision: emit: listing the covered set: open " + file.covered + ": not a directory"
	if code := decisionEnv(t).run(t.Context(), file.args(), &stdout, &stderr); code != command.ExitRefused ||
		!strings.Contains(stderr.String(), strings.TrimPrefix(want, "stele emit decision: ")) {
		t.Errorf("a file: exit = %d, stderr %q, want %d and %q", code, stderr.String(), command.ExitRefused, want)
	}

	linked := newDecisionRun(t)
	clitest.LinkOut(t, linked.covered)
	stderr.Reset()

	if code := decisionEnv(t).run(t.Context(), linked.args(), &stdout, &stderr); code != command.ExitOK {
		t.Fatalf("a symlinked directory: exit = %d, stderr %q", code, stderr.String())
	}

	if lines := clitest.MustRead(t, linked.subjects); !strings.HasSuffix(lines, "  widget.spdx.json\n") {
		t.Errorf("a symlinked directory: subjects = %q, want the document in it", lines)
	}
}

// TestReadFailureNamesItsFlag: a file or directory that is not there is
// reported as what it is and by the flag that named it.
func TestReadFailureNamesItsFlag(t *testing.T) {
	t.Parallel()

	gone := filepath.Join(t.TempDir(), "gone")
	pin := strings.Repeat("a", 40)

	px, pub := files(t), newPubFixture(t)
	plans := writePlansFixtures(t, "[]")

	coords := []string{"--policy", px.policy, "--trusted-root", px.root, "--repo", "acme/widget", "--tag", "v1.2.3"}
	pins := []string{"--signer-digest", pin, "--machinery-digest", pin}
	release := slices.Concat([]string{"verify", "release"}, coords, pins)
	vsa := slices.Concat([]string{"emit", "vsa", "--policy-uri", "https://policy.example"}, coords, pins)
	repro := []string{"verify", "repro", "--repo", "acme/widget", "--tag", "v1.2.3", "--policy", px.policy}
	manifest := theRelease(t).args("go-binary")

	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{
			"--debt",
			[]string{
				"assert", "plans", "--policy", plans.policy, "--classes", "wasm-npm",
				"--debt", filepath.Dir(plans.policy), plans.plan,
			},
			"reading the debt file (--debt, or the policy's debtFile): read ",
		},
		{
			"a build leg's plan",
			[]string{
				"assert", "plans", "--policy", plans.policy, "--classes", "wasm-npm",
				gone,
			},
			"reading a build leg's plan: open ",
		},
		{
			"--scan",
			[]string{"assert", "advisories", "--scan", gone, "--vex", t.TempDir(), "--subject", "."},
			"reading the scan (--scan): open ",
		},
		{
			"--snapshot",
			[]string{
				"assert", "evidence", "--org", "acme", "--policy", evidenceSnapshot(t).policy, "--snapshot", gone,
			},
			"--snapshot: gh: snapshot: open ",
		},
		{
			"--subjects of assert published",
			[]string{"assert", "published", "--policy", pub.policy, "--repo", "acme/widget", "--subjects", gone},
			"reading the subjects (--subjects): open ",
		},
		{
			"--images",
			[]string{"assert", "published", "--policy", pub.policy, "--repo", "acme/widget", "--images", gone},
			"reading the images (--images): open ",
		},
		{
			"--claims",
			[]string{
				"emit", "chain", "--policy", px.policy, "--trusted-root", px.root, "--repo", "acme/widget",
				"--git-dir", ".", "--committer", splitCommitter, "--claims", gone,
			},
			"reading the claims payload (--claims): open ",
		},
		{
			"--links",
			[]string{
				"emit", "chain-append", "--policy", px.policy, "--trusted-root", px.root, "--repo", "acme/widget",
				"--git-dir", ".", "--committer", splitCommitter, "--links", gone,
			},
			"--links: emit: link directory: open ",
		},
		{
			"--leg-lines", append([]string{"emit"}, append(manifest, "--leg-lines", "go-binary="+gone)...),
			"reading the go-binary lines (--leg-lines): open ",
		},
		{
			"--subjects of emit vsa", append(slices.Clone(vsa), "--subjects", gone, "--sboms", px.subjects),
			"reading the subject manifest (--subjects): open ",
		},
		{
			"--sboms of emit vsa", append(slices.Clone(vsa), "--subjects", px.subjects, "--sboms", gone),
			"reading the SBOM manifest (--sboms): open ",
		},
		{
			"--inventories of emit vsa",
			append(slices.Clone(vsa), "--subjects", px.subjects, "--sboms", px.subjects, "--inventories", gone),
			"reading the inventory plan (--inventories): open ",
		},
		{
			"--subjects of verify release", append(slices.Clone(release), "--subjects", gone, "--sboms", px.subjects),
			"reading the subject manifest (--subjects): open ",
		},
		{
			"--sboms of verify release", append(slices.Clone(release), "--subjects", px.subjects, "--sboms", gone),
			"reading the SBOM manifest (--sboms): open ",
		},
		{
			"--inventories of verify release",
			append(slices.Clone(release), "--subjects", px.subjects, "--sboms", px.subjects, "--inventories", gone),
			"reading the inventory plan (--inventories): open ",
		},
		{
			"--released", append(slices.Clone(repro), "--released", gone, "--rebuilt", px.subjects),
			"reading the released manifest (--released): open ",
		},
		{
			"--rebuilt",
			[]string{
				"verify", "repro", "--repo", "acme/widget", "--tag", "v1.2.3", "--policy", pub.policy,
				"--released", pub.path("asset.sha256"), "--rebuilt", gone,
			},
			"reading the rebuilt manifest (--rebuilt): open ",
		},
		{
			"--checkpoint",
			[]string{
				"assert", "signer-certificates", "--policy", signerPolicyFile(t, "https://log.example"),
				"--checkpoint", filepath.Dir(px.policy), "--org", "monumental-archive", "--trusted-root", px.root,
			},
			"--checkpoint: ctlog: checkpoint: read ",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			if code := runTree(
				t, scripted(t, clitest.ScriptedBV{}, clitest.ScriptedStore{}), tt.args, &stdout, &stderr,
			); code == command.ExitOK {
				t.Fatalf("exit = %d, want a refusal", code)
			}

			// What a planner refuses by name it says in its document.
			if said := stdout.String() + stderr.String(); !strings.Contains(said, tt.want) {
				t.Errorf("said %q, want it to carry %q", said, tt.want)
			}
		})
	}
}

// TestAPinFileThatWillNotReadNamesItsFlag: a pin file that is there and
// does not read is a refusal naming its scope and flag, apart from the
// one that is not there.
func TestAPinFileThatWillNotReadNamesItsFlag(t *testing.T) {
	t.Parallel()

	name, pinFile := "bases", "pins.toml"
	scopes := []*assert.BaseImageScope{{Name: &name, PinFile: &pinFile}}

	for path, want := range map[string]string{
		t.TempDir():                        "reading scope bases's pin file (--base-pins, or the policy's pinFile): read ",
		filepath.Join(t.TempDir(), "gone"): "pass --base-pins bases=<path>",
	} {
		if _, err := readPinFiles(scopes, basePins{name: path}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("readPinFiles = %v, want it to carry %q", err, want)
		}
	}
}
