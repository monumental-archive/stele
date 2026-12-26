// Fuzz targets for the bytes a certificate log and an earlier run hand
// this package (#510): a log's leaf holds whatever certificate somebody
// submitted, and a checkpoint is a file kept outside this process. The
// seeds are recorded entries of both types and checkpoints stele wrote;
// each directory's SOURCE.md says where they came from.

package ctlog_test

import (
	"path/filepath"
	"testing"

	"github.com/monumental-archive/stele/internal/ctlog"
	"github.com/monumental-archive/stele/internal/testfile"
)

func FuzzParseLeaf(f *testing.F) {
	for _, dir := range []string{capturedDir, "testdata"} {
		for _, answer := range testfile.Glob(f, filepath.Join(dir, "ct-*.json")) {
			f.Add(leafOf(f, answer))
		}
	}

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := ctlog.ParseLeaf(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzReadCheckpoint(f *testing.F) {
	for _, checkpoint := range testfile.Glob(f, "testdata/checkpoint-*.json") {
		f.Add(string(checkpoint))
	}

	f.Fuzz(func(t *testing.T, body string) {
		if _, err := ctlog.ReadCheckpoint(writeFile(t, body)); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
