// How the commands reach files: a directory a flag named is read and
// written inside itself, a file that will not read is reported under the
// flag that named it, and a document that will not land is too
// (stele#595).

package cli

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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

	px, links := clitest.NewInputs(t), t.TempDir()
	link := "0001-" + strings.Repeat("a", 40) + ".json"
	clitest.WriteTree(t, links, map[string]string{link: "{}"})
	clitest.LinkOut(t, filepath.Join(links, link))

	got := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{}).ran(t, []string{
		"emit", "chain-append", "--policy", px.Policy, "--trusted-root", px.Root, "--repo", "acme/widget",
		"--git-dir", ".", "--committer", splitCommitter, "--links", links,
	})
	want := "--links: emit: " + link + " in the link directory is not a link file"

	if got.Code == command.ExitOK || !strings.Contains(got.Stderr, want) {
		t.Errorf("%+v, want a refusal carrying %q", got, want)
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

	px := clitest.NewInputs(t)

	coords := []string{"--policy", px.Policy, "--trusted-root", px.Root, "--repo", "acme/widget", "--tag", "v1.2.3"}
	pins := []string{"--signer-digest", pin, "--machinery-digest", pin}
	vsa := slices.Concat([]string{"emit", "vsa", "--policy-uri", "https://policy.example"}, coords, pins)
	manifest := theRelease(t).args("go-binary")

	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{
			"--claims",
			[]string{
				"emit", "chain", "--policy", px.Policy, "--trusted-root", px.Root, "--repo", "acme/widget",
				"--git-dir", ".", "--committer", splitCommitter, "--claims", gone,
			},
			"reading the claims payload (--claims): open ",
		},
		{
			"--links",
			[]string{
				"emit", "chain-append", "--policy", px.Policy, "--trusted-root", px.Root, "--repo", "acme/widget",
				"--git-dir", ".", "--committer", splitCommitter, "--links", gone,
			},
			"--links: emit: link directory: open ",
		},
		{
			"--leg-lines", append([]string{"emit"}, append(manifest, "--leg-lines", "go-binary="+gone)...),
			"reading the go-binary lines (--leg-lines): open ",
		},
		{
			"--subjects of emit vsa", append(slices.Clone(vsa), "--subjects", gone, "--sboms", px.Subjects),
			"reading the subject manifest (--subjects): open ",
		},
		{
			"--sboms of emit vsa", append(slices.Clone(vsa), "--subjects", px.Subjects, "--sboms", gone),
			"reading the SBOM manifest (--sboms): open ",
		},
		{
			"--inventories of emit vsa",
			append(slices.Clone(vsa), "--subjects", px.Subjects, "--sboms", px.Subjects, "--inventories", gone),
			"reading the inventory plan (--inventories): open ",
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
