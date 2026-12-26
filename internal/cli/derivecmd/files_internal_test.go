// How the derive modes reach files: a directory a flag named is read
// inside itself, and a file that will not read is reported under the
// flag that named it (stele#595).

package derivecmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// TestDirectoryReadsStayInside: a file symlinked out of the directory a
// flag named is refused by the read, though it holds exactly what the
// command accepted when it was inside.
func TestDirectoryReadsStayInside(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name    string
		arrange func(t *testing.T) (args []string, file string)
		want    string
	}{
		{
			name: "derive claims --snapshot",
			want: "rules/branches/main.json: " + clitest.Escaped,
			arrange: func(t *testing.T) ([]string, string) {
				t.Helper()

				f := newClaimsFixture(t)

				return append([]string{"derive"}, f.args()...),
					filepath.Join(f.snapshot, "acme", "widget", "rules", "branches", "main.json")
			},
		},
		{
			name: "derive claims --canon-root",
			want: "claims: reading mise/config.toml from the reviewed tree (--canon-root): " +
				"openat mise/config.toml: " + clitest.Escaped,
			arrange: func(t *testing.T) ([]string, string) {
				t.Helper()

				f := newClaimsFixture(t)

				return append([]string{"derive"}, f.args()...), filepath.Join(f.canon, "mise", "config.toml")
			},
		},
		{
			name: "derive inventory-plan --crate-dir",
			want: "reading Cargo.toml: openat Cargo.toml: " + clitest.Escaped,
			arrange: func(t *testing.T) ([]string, string) {
				t.Helper()

				dir := fixtureCrateDir(t)

				return []string{
					"derive", "inventory-plan", "--class", "pgrx-extension", "--variant", "17",
					"--policy", writeInventoryPlanPolicy(t, inventoryPlanPolicy), "--crate-dir", dir,
				}, filepath.Join(dir, "Cargo.toml")
			},
		},
		{
			name: "derive subjects --dir",
			want: "derive subjects: release: reading asset ",
			arrange: func(t *testing.T) ([]string, string) {
				t.Helper()

				dir := filepath.Join(t.TempDir(), "assets")
				if err := os.CopyFS(dir, os.DirFS(filepath.Join(subjectsFixtures, "go", "assets"))); err != nil {
					t.Fatal(err)
				}

				return []string{
					"derive", "subjects", "--policy", subjectsPolicy, "--class", "go-binary",
					"--expected", filepath.Join(subjectsFixtures, "go", "expected.json"), "--dir", dir,
				}, filepath.Join(dir, "tool-1.2.3-darwin-amd64.tar.gz")
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			clitest.StaysInside(t, func() (func() clitest.Ran, string) {
				args, file := tt.arrange(t)

				return func() clitest.Ran { return newDeriveTestEnv(t).ran(t, args) }, file
			}, command.ExitRefused, tt.want)
		})
	}
}

// TestDirectoriesThatReadNoLink: the readers that take only regular
// files never followed a symlink, and still do not: the linked file is
// not one of the directory's.
func TestDirectoriesThatReadNoLink(t *testing.T) {
	t.Parallel()

	dir := vexFixture(t, "")
	workflows, inventories := filepath.Join(dir, "workflows"), filepath.Join(dir, "dist")
	clitest.WriteTree(t, dir, map[string]string{
		"workflows/publish.yml": clitest.SignerCall(signerPath + "@" + signerPinA),
		"dist/a.spdx.json":      spdx("a"),
	})
	clitest.LinkOut(t, filepath.Join(workflows, "publish.yml"))
	clitest.LinkOut(t, filepath.Join(inventories, "a.spdx.json"))

	policy := signerPolicy(t, t.TempDir(), signerPath)

	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{
			"derive signer-digest --workflows",
			[]string{"derive", "signer-digest", "--policy", policy, "--workflows", workflows},
			"derive signer-digest: " + workflows + " pins no sign.yml uses: ",
		},
		{
			"derive vex --inventories",
			append([]string{"derive"}, inventoriesArgs(dir, inventories)...),
			"holds no *.spdx.json inventory",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := newDeriveTestEnv(t).ran(t, tt.args)
			if got.Code != command.ExitRefused || !strings.Contains(got.Stderr, tt.want) {
				t.Errorf("%+v, want exit %d saying %q", got, command.ExitRefused, tt.want)
			}
		})
	}
}

// TestReadFailureNamesItsFlag: a file or directory that is not there is
// reported as what it is and by the flag that named it.
func TestReadFailureNamesItsFlag(t *testing.T) {
	t.Parallel()

	gone := filepath.Join(t.TempDir(), "gone")
	policy := signerPolicy(t, t.TempDir(), signerPath)
	claimed, decided, vexed := newClaimsFixture(t), vexSubjectsSnapshot(t), vexFixture(t, "")

	claimed.canon = gone

	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{
			"--canon-root", append([]string{"derive"}, claimed.args()...),
			"opening the reviewed tree (--canon-root): open ",
		},
		{
			"--workflows",
			[]string{"derive", "signer-digest", "--policy", policy, "--workflows", gone},
			"reading the workflows (--workflows): open ",
		},
		{
			"--workflow",
			[]string{"derive", "signer-digest", "--policy", policy, "--workflow", gone},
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
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := newDeriveTestEnv(t).ran(t, tt.args)
			if got.Code == command.ExitOK {
				t.Fatalf("exit = %d, want a refusal", got.Code)
			}

			// What a planner refuses by name it says in its document.
			if said := got.Stdout + got.Stderr; !strings.Contains(said, tt.want) {
				t.Errorf("said %q, want it to carry %q", said, tt.want)
			}
		})
	}

	t.Run("--changelog", func(t *testing.T) {
		t.Parallel()

		got := runNotes(t, releaseHistory(), "--changelog", gone)
		if want := "derive notes: reading the changelog (--changelog): open "; got.code != command.ExitRefused ||
			!strings.Contains(got.stderr, want) {
			t.Errorf("exit = %d, stderr %q, want it to carry %q", got.code, got.stderr, want)
		}
	})
}
