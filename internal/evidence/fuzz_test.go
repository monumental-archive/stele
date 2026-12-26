package evidence_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/evidence"
	"github.com/monumental-archive/stele/internal/testfile"
)

// FuzzParse reads the manifest a release publishes: another job wrote it,
// and a verifier downloads it from a release anybody may have cut. The
// seeds are the manifests two releases published, one of an image alone and
// one of five classes.
func FuzzParse(f *testing.F) {
	f.Add(testfile.Read(f, "../cli/levelcmd/testdata/iiif-server-0.2.4/evidence-manifest.json.published"))
	f.Add(testfile.Read(f, "../cli/emitcmd/testdata/release-lab-0.28.4/evidence-manifest.json.golden"))

	f.Fuzz(func(_ *testing.T, raw []byte) {
		if _, err := evidence.Parse(raw); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
