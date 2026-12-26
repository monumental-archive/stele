package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/evidence"
)

// emitSaid is a golden of this command.
func emitSaid(name string) string { return filepath.Join("testdata", "emit-said", name+".golden") }

// TestEmitDecisionSays: the output a run could not write is named by its
// flag, and the half already written goes.
func TestEmitDecisionSays(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name  string
		spoil func(r *decisionRun)
	}{
		{name: "decision", spoil: func(*decisionRun) {}},
		{name: "decision-no-subjects", spoil: func(r *decisionRun) { r.subjects = filepath.Join(r.covered, "no", "s") }},
		{name: "decision-no-predicate", spoil: func(r *decisionRun) { r.predicate = filepath.Join(r.covered, "no", "p") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := newDecisionRun(t)
			tt.spoil(&r)

			got := decisionEnv(t).ran(t, r.args())
			clitest.Said(t, got, emitSaid(tt.name), r.covered, "COVERED")

			if got.Code != command.ExitOK && written(r.subjects) {
				t.Error("a refused run left its subjects behind")
			}
		})
	}
}

// TestEmitChainSaysWhatItSigned: the signing half says how many links it
// wrote, and that it published none.
func TestEmitChainSaysWhatItSigned(t *testing.T) {
	t.Parallel()

	w := newSplitWorld(t)
	rev := splitGit(t, w.seed, "rev-parse", "HEAD")
	out := filepath.Join(t.TempDir(), "links")

	clitest.Said(t, w.env.ran(t, w.chainArgs(cloneFlags(w.remote(t)), rev, "--genesis", "--no-append", "--out", out)),
		emitSaid("chain-no-append"), out, "LINKS", rev, "REVISION", rev[:12], "REVISION")
}

// TestEmitVerdictsSay: each verdict says what it is about and where it
// went, or the flag whose file could not be written.
func TestEmitVerdictsSay(t *testing.T) {
	t.Parallel()

	w := newSourceWorld(t)
	w.build(t)

	policy := taglessPolicy(t)
	nowhere := filepath.Join(t.TempDir(), "no", "verdict.json")
	swaps := func(out string) []string { return []string{w.commit, "COMMIT", w.commit[:12], "COMMIT", out, "OUT"} }

	vsa := w.emitVSA(t, policy, "")
	clitest.Said(t, vsa.Ran, emitSaid("vsa"), swaps(vsa.predicate)...)
	clitest.Said(t, w.emitVSA(t, policy, "", "--out", nowhere).Ran, emitSaid("vsa-unwritable"), swaps(nowhere)...)

	source := w.emitSource(t, sourcePolicy(t, true))
	clitest.Said(t, source.Ran, emitSaid("source-vsa"), swaps(source.source)...)
	clitest.Said(t, w.emitSource(t, sourcePolicy(t, true), "--out", nowhere).Ran,
		emitSaid("source-vsa-unwritable"), swaps(nowhere)...)
}

// TestEmitEnrichmentOverAnUnreadableTree: a policy tree that may be
// passed through and not opened is refused by its flag.
func TestEmitEnrichmentOverAnUnreadableTree(t *testing.T) {
	t.Parallel()

	w := newEnrWorld(t)
	if err := os.Chmod(w.tree, 0o300); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := os.Chmod(w.tree, 0o700); err != nil {
			t.Error(err)
		}
	})

	clitest.Said(t, w.env.ran(t, w.args()), emitSaid("enrichment-unreadable-tree"), w.tree, "TREE")
}

// TestEmitManifestSays: what placing the inputs did is said once the
// manifest stands, and so is what it holds. One that could not be
// written says neither.
func TestEmitManifestSays(t *testing.T) {
	t.Parallel()

	r := theRelease(t)
	out := filepath.Join(t.TempDir(), "manifest.json")

	clitest.Said(t, newEmitTestEnv(t).ran(t,
		append([]string{"emit"}, r.args("go-binary,oci-image", "--leg-lines", goBinaryLines(t), "--out", out)...)),
		emitSaid("manifest"))

	r, nowhere := theRelease(t), filepath.Join(t.TempDir(), "no", "manifest.json")

	clitest.Said(t, newEmitTestEnv(t).ran(t,
		append([]string{"emit"}, r.args("go-binary,oci-image", "--leg-lines", goBinaryLines(t), "--out", nowhere)...)),
		emitSaid("manifest-unwritable"), nowhere, "OUT")
}

// TestEmitManifestRefusesWhatWouldNotReadBack: two names that differ only
// in bytes JSON cannot carry are one name to the reader, so the manifest
// that told them apart is not written.
func TestEmitManifestRefusesWhatWouldNotReadBack(t *testing.T) {
	t.Parallel()

	ma := &manifestArgs{
		classes: []string{"go-binary"}, storeVSA: true, machineryVersion: "1.0.0",
		entries: []evidence.Entry{
			evidence.NewEvidence("a\xfe", sumOf("one")), evidence.NewEvidence("a\xff", sumOf("two")),
		},
	}

	var doc bytes.Buffer

	const want = "emit manifest: the rendered bytes do not read back: evidence: entry \"a\ufffd\" appears twice" +
		" — what a release published is a set"
	if err := runEmitManifest(t.Context(), ma, &doc, command.NewLatch(io.Discard)); err == nil || err.Error() != want {
		t.Errorf("runEmitManifest = %v, want %s", err, want)
	}

	if doc.Len() != 0 {
		t.Errorf("a refused manifest was written: %s", doc.String())
	}
}

// TestCosignSignerCannotStageItsPayload: a payload that cannot be put
// down is said, and nothing is signed.
func TestCosignSignerCannotStageItsPayload(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "payload.json"), 0o700); err != nil {
		t.Fatal(err)
	}

	const want = "staging the payload: openat payload.json: is a directory"
	if _, err := (cosignSigner{dir: dir}).Sign(t.Context(), []byte(`{}`)); err == nil || err.Error() != want {
		t.Errorf("Sign = %v, want %s", err, want)
	}
}
