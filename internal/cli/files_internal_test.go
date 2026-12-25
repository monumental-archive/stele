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
)

// escaped is what the directory's own open says of a name that leaves
// it.
const escaped = "path escapes from parent"

// linkOut moves the file or directory at path out of its directory and
// leaves a symlink to it in its place: a reader that follows the link
// reads exactly what was there before.
func linkOut(t *testing.T, path string) {
	t.Helper()

	outside := filepath.Join(t.TempDir(), filepath.Base(path))
	if err := os.Rename(path, outside); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
}

// copyTree copies the directory at from, a committed fixture, to a
// directory the test may change.
func copyTree(t *testing.T, from string) string {
	t.Helper()

	to := filepath.Join(t.TempDir(), "copy")
	if err := os.CopyFS(to, os.DirFS(from)); err != nil {
		t.Fatal(err)
	}

	return to
}

// directoryRead is one command over a directory a flag named: file is
// what it reads there, code how it ends when the read is refused.
type directoryRead struct {
	name    string
	arrange func(t *testing.T, e *env) (args []string, file string)
	code    int
	want    string
}

// directoryReads is a row per command and directory flag whose read
// followed a symlink before the directory was opened as a root.
func directoryReads() []directoryRead {
	return []directoryRead{
		{
			name: "assert advisories --vex", code: exitUsage,
			want: "stele assert advisories: vex decisions (--vex): openat d.openvex.json: " + escaped,
			arrange: func(t *testing.T, _ *env) ([]string, string) {
				t.Helper()

				f := advisoryFixture(t, scanConfig+calledFinding, "not_affected")

				return []string{"assert", "advisories", "--scan", f.scan, "--vex", f.vex, "--subject", "."},
					filepath.Join(f.vex, "d.openvex.json")
			},
		},
		{
			name: "assert blast-radius --vex", code: exitUsage,
			want: "stele assert blast-radius: vex decisions (--vex): openat ",
			arrange: func(t *testing.T, e *env) ([]string, string) {
				t.Helper()

				f := blastSnapshot(t)
				e.reads(snapshotAt(t, f.dir))
				withScanner(e, cliScanner{out: `{"results": [{"packages": [{
				  "package": {"name": "serde_cbor", "version": "0.11.2", "ecosystem": "crates.io"},
				  "vulnerabilities": [{"id": "RUSTSEC-2021-0127", "affected": []}]}]}]}`})

				return []string{"assert", "blast-radius", "--org", "acme", "--policy", f.policy, "--vex", f.vex},
					firstFile(t, f.vex)
			},
		},
		{
			name: "emit enrichment --policy-tree", code: exitRefused,
			want: "the policy tree (--policy-tree): openat mise/mise.lock: " + escaped,
			arrange: func(t *testing.T, e *env) ([]string, string) {
				t.Helper()

				w := newEnrWorld(t)
				e.newForge = w.env.newForge

				return w.args(), filepath.Join(w.tree, "mise", "mise.lock")
			},
		},
		{
			name: "assert permissions --tree", code: exitUsage,
			want: "the reusable tree (--tree): reading ",
			arrange: func(t *testing.T, _ *env) ([]string, string) {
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
			name: "assert permissions --callers", code: exitBlind,
			want: "the callers (--callers): reading ",
			arrange: func(t *testing.T, _ *env) ([]string, string) {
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
			name: "assert evidence --snapshot", code: exitBlind,
			want: "gh: snapshot acme/repos.json: openat acme/repos.json: " + escaped,
			arrange: func(t *testing.T, _ *env) ([]string, string) {
				t.Helper()

				snap := evidenceSnapshot(t)

				return []string{"assert", "evidence", "--org", "acme", "--policy", snap.policy, "--snapshot", snap.dir},
					filepath.Join(snap.dir, "acme", "repos.json")
			},
		},
		{
			name: "derive claims --snapshot", code: exitRefused,
			want: "rules/branches/main.json: " + escaped,
			arrange: func(t *testing.T, _ *env) ([]string, string) {
				t.Helper()

				f := newClaimsFixture(t)

				return append([]string{"derive"}, f.args()...),
					filepath.Join(f.snapshot, "acme", "widget", "rules", "branches", "main.json")
			},
		},
		{
			name: "derive claims --canon-root", code: exitRefused,
			want: "claims: reading mise/config.toml from the reviewed tree (--canon-root): " +
				"openat mise/config.toml: " + escaped,
			arrange: func(t *testing.T, _ *env) ([]string, string) {
				t.Helper()

				f := newClaimsFixture(t)

				return append([]string{"derive"}, f.args()...), filepath.Join(f.canon, "mise", "config.toml")
			},
		},
		{
			name: "derive inventory-plan --crate-dir", code: exitRefused,
			want: "reading Cargo.toml: openat Cargo.toml: " + escaped,
			arrange: func(t *testing.T, _ *env) ([]string, string) {
				t.Helper()

				dir := fixtureCrateDir(t)

				return []string{
					"derive", "inventory-plan", "--class", "pgrx-extension", "--variant", "17",
					"--policy", writeInventoryPlanPolicy(t, inventoryPlanPolicy), "--crate-dir", dir,
				}, filepath.Join(dir, "Cargo.toml")
			},
		},
		{
			name: "derive subjects --dir", code: exitRefused,
			want: "derive subjects: release: reading asset ",
			arrange: func(t *testing.T, _ *env) ([]string, string) {
				t.Helper()

				dir := copyTree(t, filepath.Join(subjectsFixtures, "go", "assets"))

				return []string{
					"derive", "subjects", "--policy", subjectsPolicy, "--class", "go-binary",
					"--expected", filepath.Join(subjectsFixtures, "go", "expected.json"), "--dir", dir,
				}, firstFile(t, dir)
			},
		},
		{
			name: "emit manifest --assets-dir", code: exitUsage,
			want: "--assets-dir: statat " + widget + ": " + escaped,
			arrange: func(t *testing.T, _ *env) ([]string, string) {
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

			inside := newTestEnv(t)
			args, _ := tt.arrange(t, inside)

			var stdout, stderr bytes.Buffer
			if code := runIn(t, inside, args, &stdout, &stderr); code != exitOK {
				t.Fatalf("inside: exit = %d, want %d: %s%s", code, exitOK, stdout.String(), stderr.String())
			}

			linked := newTestEnv(t)
			args, file := tt.arrange(t, linked)
			linkOut(t, file)
			stdout.Reset()
			stderr.Reset()

			code := runIn(t, linked, args, &stdout, &stderr)
			said := stdout.String() + stderr.String()

			if code != tt.code || !strings.Contains(said, tt.want) || !strings.Contains(said, escaped) {
				t.Errorf("linked out: exit = %d, said %q, want %d and %q", code, said, tt.code, tt.want)
			}
		})
	}
}

// TestDirectoriesThatReadNoLink: the readers that take only regular
// files never followed a symlink, and still do not: the linked file is
// not one of the directory's.
func TestDirectoriesThatReadNoLink(t *testing.T) {
	t.Parallel()

	workflows := t.TempDir()
	write(t, filepath.Join(workflows, "publish.yml"), signerCall(relSignerWF+"@"+signerCommit))
	linkOut(t, filepath.Join(workflows, "publish.yml"))

	vexDir := vexFixture(t, "")
	inventories := filepath.Join(vexDir, "dist")
	write(t, filepath.Join(inventories, "a.spdx.json"), spdx("a"))
	linkOut(t, filepath.Join(inventories, "a.spdx.json"))

	px, links := files(t), t.TempDir()
	link := "0001-" + strings.Repeat("a", 40) + ".json"
	write(t, filepath.Join(links, link), "{}")
	linkOut(t, filepath.Join(links, link))

	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{
			"derive signer-digest --workflows",
			[]string{"derive", "signer-digest", "--policy", px.policy, "--workflows", workflows},
			"derive signer-digest: ",
		},
		{
			"derive vex --inventories",
			append([]string{"derive"}, inventoriesArgs(vexDir, inventories)...),
			"holds no *.spdx.json inventory",
		},
		{
			"emit chain-append --links",
			[]string{
				"emit", "chain-append", "--policy", px.policy, "--trusted-root", px.root, "--repo", "acme/widget",
				"--git-dir", ".", "--committer", splitCommitter, "--links", links,
			},
			"--links: emit: " + link + " in the link directory is not a link file",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			code := runIn(t, scriptedEnv(t, scriptedBV{}, scriptedStore{}), tt.args, &stdout, &stderr)
			if code == exitOK || !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("exit = %d, stderr %q, want a refusal carrying %q", code, stderr.String(), tt.want)
			}
		})
	}
}

// TestCaptureStaysInside: a capture is not written through a symlink
// that leaves its directory, where no replay would read it back.
func TestCaptureStaysInside(t *testing.T) {
	t.Parallel()

	snap := evidenceSnapshot(t)
	e := newTestEnv(t)
	e.reads(snapshotAt(t, snap.dir))

	into, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(into, "acme")); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	args := []string{"assert", "evidence", "--org", "acme", "--policy", snap.policy, "--capture", into}

	code := runIn(t, e, args, &stdout, &stderr)
	if code != exitBlind || !strings.Contains(stderr.String(), "gh: capture acme/repos.json: ") ||
		!strings.Contains(stderr.String(), escaped) {
		t.Errorf("exit = %d, stderr %q, want %d and the escape refused", code, stderr.String(), exitBlind)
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
	if code := runIn(t, decisionEnv(t), file.args(), &stdout, &stderr); code != exitRefused ||
		!strings.Contains(stderr.String(), strings.TrimPrefix(want, "stele emit decision: ")) {
		t.Errorf("a file: exit = %d, stderr %q, want %d and %q", code, stderr.String(), exitRefused, want)
	}

	linked := newDecisionRun(t)
	linkOut(t, linked.covered)
	stderr.Reset()

	if code := runIn(t, decisionEnv(t), linked.args(), &stdout, &stderr); code != exitOK {
		t.Fatalf("a symlinked directory: exit = %d, stderr %q", code, stderr.String())
	}

	if lines := readFile(t, linked.subjects); !strings.HasSuffix(lines, "  widget.spdx.json\n") {
		t.Errorf("a symlinked directory: subjects = %q, want the document in it", lines)
	}
}

// TestReadFailureNamesItsFlag: a file or directory that is not there is
// reported as what it is and by the flag that named it.
func TestReadFailureNamesItsFlag(t *testing.T) {
	t.Parallel()

	gone := filepath.Join(t.TempDir(), "gone")
	pin := strings.Repeat("a", 40)

	px, claimed, pub := files(t), newClaimsFixture(t), newPubFixture(t)
	plans := writePlansFixtures(t, "[]")
	decided := vexSubjectsSnapshot(t)
	vexed := vexFixture(t, "")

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
				"--machinery-version", "1.43.0", "--debt", filepath.Dir(plans.policy), plans.plan,
			},
			"reading the debt file (--debt, or the policy's debtFile): read ",
		},
		{
			"a build leg's plan",
			[]string{
				"assert", "plans", "--policy", plans.policy, "--classes", "wasm-npm",
				"--machinery-version", "1.43.0", gone,
			},
			"reading a build leg's plan: open ",
		},
		{
			"--scan",
			[]string{"assert", "advisories", "--scan", gone, "--vex", filepath.Join(vexed, "vex"), "--subject", "."},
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
			"--canon-root", append([]string{"derive"}, setFlag(claimed.args(), "--canon-root", gone)...),
			"opening the reviewed tree (--canon-root): open ",
		},
		{
			"--workflows",
			[]string{"derive", "signer-digest", "--policy", px.policy, "--workflows", gone},
			"reading the workflows (--workflows): open ",
		},
		{
			"--workflow",
			[]string{"derive", "signer-digest", "--policy", px.policy, "--workflow", gone},
			"reading the workflow (--workflow): open ",
		},
		{
			"--message-file",
			[]string{"derive", "commit", "--message-file", gone},
			"reading the message (--message-file): open ",
		},
		{
			"--expected",
			[]string{
				"derive", "subjects", "--policy", subjectsPolicy, "--class", "go-binary", "--expected", gone,
				"--dir", filepath.Join(subjectsFixtures, "go", "assets"),
			},
			"reading the planned legs (--expected): open ",
		},
		{
			"--union",
			[]string{
				"derive", "sbom", "--union", gone, "--union-name", "widget@v1.2.3", "--created", "2026-01-01T00:00:00Z",
			},
			"reading a document of the view (--union): open ",
		},
		{
			"--subjects of derive vex", append([]string{"derive"}, vexArgsFor(vexed, "p="+gone)...),
			"derive vex: p: reading its inventory (--subjects): open ",
		},
		{
			"--decision",
			[]string{
				"derive", "vex-subjects", "--org", "acme", "--policy", decided.policy, "--snapshot", decided.dir,
				"--decision", gone,
			},
			"reading the decision (--decision): open ",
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

			if code := runIn(t, scriptedEnv(t, scriptedBV{}, scriptedStore{}), tt.args, &stdout, &stderr); code == exitOK {
				t.Fatalf("exit = %d, want a refusal", code)
			}

			// What a planner refuses by name it says in its document.
			if said := stdout.String() + stderr.String(); !strings.Contains(said, tt.want) {
				t.Errorf("said %q, want it to carry %q", said, tt.want)
			}
		})
	}

	t.Run("--changelog", func(t *testing.T) {
		t.Parallel()

		got := runNotes(t, releaseHistory(), "--changelog", gone)
		if want := "derive notes: reading the changelog (--changelog): open "; got.code != exitRefused ||
			!strings.Contains(got.stderr, want) {
			t.Errorf("exit = %d, stderr %q, want it to carry %q", got.code, got.stderr, want)
		}
	})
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

// TestWrittenDocumentReportsItsFailure: the one writer, on a path whose
// directory does not exist, returns an error naming the flag.
func TestWrittenDocumentReportsItsFailure(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "absent", "doc.json")

	err := writeDoc("--facts-out", path, ownerRW, verbatim([]byte("{}")))
	if want := "--facts-out: open " + path + ": no such file or directory"; err == nil || err.Error() != want {
		t.Fatalf("writeDoc = %v, want %q", err, want)
	}
}

// TestAWrittenDocumentKeepsItsMode: a document is created with the mode
// its writer asked for, and holds the bytes it was given.
func TestAWrittenDocumentKeepsItsMode(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "doc.json")
	if err := writeDoc("--out", path, ownerRW, verbatim([]byte("{}"))); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if got := readFile(t, path); info.Mode().Perm() != ownerRW || got != "{}" {
		t.Errorf("mode = %v, content = %q, want %v and {}", info.Mode().Perm(), got, os.FileMode(ownerRW))
	}
}
