// Fuzz targets for what this command reads itself (#510): the
// enrichment's trees, whose file names and files are another
// repository's, and the committer a caller states. The files are two of a
// release's recorded run, each at a place a policy tree holds one; the
// committers are the ones the package's own tests state.

package emitcmd

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/testfile"
)

// FuzzEnrichTreesRead lays one file out as the input says and reads it
// from both trees. The policy tree is the directory a forge snapshot
// keeps the released source's files in, so one file is in the two.
func FuzzEnrichTreesRead(f *testing.F) {
	const recorded = "testdata/release-lab-0.28.4/"

	f.Add("CITATION.cff", testfile.Read(f, recorded+"machinery/CITATION.cff"))
	f.Add("slsa/policy.json", testfile.Read(f, recorded+"policy.json"))

	f.Fuzz(func(t *testing.T, path string, content []byte) {
		snapshot := t.TempDir()
		files := filepath.Join(snapshot, "acme", "widget", "files", enrSource)

		if err := os.MkdirAll(files, 0o700); err != nil {
			t.Fatal(err)
		}

		root, err := os.OpenRoot(files)
		if err != nil {
			t.Fatal(err)
		}
		defer command.CloseSession(root, t.Output())

		// A name no tree can hold is still one the reader is asked for,
		// so a file that cannot be laid out is read all the same.
		if err := errors.Join(
			root.MkdirAll(filepath.Dir(path), 0o700), root.WriteFile(path, content, 0o600),
		); err != nil {
			t.Logf("a name no directory can hold: %v", err)
		}

		trees := enrichTrees{
			args: &enrichmentArgs{source: enrSource}, policyTree: root, owner: "acme", repo: "widget",
			forge: clitest.SnapshotAt(t, snapshot),
		}

		for _, tree := range []string{emit.TreePolicy, emit.TreeSource} {
			if _, _, err := trees.Read(t.Context(), tree, path); err != nil {
				continue // a refusal is an answer; only a panic is a finding
			}
		}
	})
}

func FuzzParseAuthor(f *testing.F) {
	for _, spec := range []string{
		splitCommitter,
		"<> <attest@example.test>",
		"",
		"nobody",
		"n e>",
		"n <e",
		"<e>",
		" <e>",
		"<>",
	} {
		f.Add(spec)
	}

	f.Fuzz(func(_ *testing.T, spec string) {
		if _, err := parseAuthor(spec); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
