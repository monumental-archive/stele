// How assert reaches files: a directory a flag named is read and written
// inside itself, and a file that will not read is reported under the flag
// that named it (stele#595).

package assertcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// directoryRead is one target over a directory a flag named: file is
// what it reads there, code how it ends when the read is refused.
type directoryRead struct {
	name    string
	arrange func(t *testing.T, e *assertEnv) (args []string, file string)
	code    int
	want    string
}

// directoryReads is a row per target and directory flag whose read
// followed a symlink before the directory was opened as a root.
func directoryReads() []directoryRead {
	return []directoryRead{
		{
			name: "assert advisories --vex", code: command.ExitUsage,
			want: "stele assert advisories: vex decisions (--vex): openat d.openvex.json: " + clitest.Escaped,
			arrange: func(t *testing.T, _ *assertEnv) ([]string, string) {
				t.Helper()

				f := advisoryFixture(t, scanConfig+calledFinding, "not_affected")

				return []string{"assert", "advisories", "--scan", f.scan, "--vex", f.vex, "--subject", "."},
					filepath.Join(f.vex, "d.openvex.json")
			},
		},
		{
			name: "assert blast-radius --vex", code: command.ExitUsage,
			want: "stele assert blast-radius: vex decisions (--vex): openat ",
			arrange: func(t *testing.T, e *assertEnv) ([]string, string) {
				t.Helper()

				f := blastSnapshot(t)
				e.reads(clitest.SnapshotAt(t, f.Dir))
				clitest.WithScanner(e.Env, clitest.ScriptedScanner{Report: `{"results": [{"packages": [{
				  "package": {"name": "serde_cbor", "version": "0.11.2", "ecosystem": "crates.io"},
				  "vulnerabilities": [{"id": "RUSTSEC-2021-0127", "affected": []}]}]}]}`})

				return []string{"assert", "blast-radius", "--org", "acme", "--policy", f.Policy, "--vex", f.vex},
					firstFile(t, f.vex)
			},
		},
		{
			name: "assert permissions --tree", code: command.ExitUsage,
			want: "the reusable tree (--tree): reading ",
			arrange: func(t *testing.T, _ *assertEnv) ([]string, string) {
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
			arrange: func(t *testing.T, _ *assertEnv) ([]string, string) {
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
			arrange: func(t *testing.T, _ *assertEnv) ([]string, string) {
				t.Helper()

				snap := evidenceSnapshot(t)

				return []string{"assert", "evidence", "--org", "acme", "--policy", snap.Policy, "--snapshot", snap.Dir},
					filepath.Join(snap.Dir, "acme", "repos.json")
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
// target accepted when it was inside.
func TestDirectoryReadsStayInside(t *testing.T) {
	t.Parallel()

	for _, tt := range directoryReads() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			clitest.StaysInside(t, func() (func() clitest.Ran, string) {
				e := newAssertEnv(clitest.NewEnv(t))
				args, file := tt.arrange(t, e)

				return func() clitest.Ran { return e.ran(t, args) }, file
			}, tt.code, tt.want)
		})
	}
}

// TestCaptureStaysInside: a capture is not written through a symlink
// that leaves its directory, where no replay would read it back.
func TestCaptureStaysInside(t *testing.T) {
	t.Parallel()

	snap := evidenceSnapshot(t)
	e := newAssertEnv(clitest.NewEnv(t))
	e.reads(clitest.SnapshotAt(t, snap.Dir))

	into, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(into, "acme")); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	args := []string{"assert", "evidence", "--org", "acme", "--policy", snap.Policy, "--capture", into}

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

// TestReadFailureNamesItsFlag: a file or directory that is not there is
// reported as what it is and by the flag that named it.
func TestReadFailureNamesItsFlag(t *testing.T) {
	t.Parallel()

	gone := filepath.Join(t.TempDir(), "gone")
	px, pub := clitest.NewInputs(t), newPubFixture(t)
	plans := writePlansFixtures(t, "[]")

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
				"assert", "evidence", "--org", "acme", "--policy", evidenceSnapshot(t).Policy, "--snapshot", gone,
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
			"--checkpoint",
			[]string{
				"assert", "signer-certificates", "--policy", signerPolicyFile(t, "https://log.example"),
				"--checkpoint", filepath.Dir(px.Policy), "--org", "monumental-archive", "--trusted-root", px.Root,
			},
			"--checkpoint: ctlog: checkpoint: read ",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := newAssertEnv(clitest.NewEnv(t)).ran(t, tt.args)
			if got.Code == command.ExitOK || !strings.Contains(got.Stderr, tt.want) {
				t.Fatalf("%+v, want a refusal carrying %q", got, tt.want)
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
