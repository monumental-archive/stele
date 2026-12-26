package published_test

import (
	"errors"
	"testing"

	"github.com/monumental-archive/stele/internal/published"
	"github.com/monumental-archive/stele/internal/testfile"
)

// FuzzParseFiles reads a sha256sum manifest through the record reader and
// through both readers built on it: the plan's refuses a manifest the
// other two take. The seeds are the manifests of two recorded releases.
func FuzzParseFiles(f *testing.F) {
	f.Add(string(testfile.Read(f, "../cli/levelcmd/testdata/iiif-server-0.2.4/checksums.txt")))
	f.Add(string(testfile.Read(f, "../cli/emitcmd/testdata/release-lab-0.28.4/assets.sha256")))

	f.Fuzz(func(_ *testing.T, text string) {
		_, files := published.ParseFiles(text)
		_, subjects := published.ParseSubjects(text)
		_, plan := published.ParsePlan(text)

		if errors.Join(files, subjects, plan) != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

// FuzzParseImages reads the image subjects a build hands on. The seeds are
// recorded signing matrices, one with a key the reader does not use.
func FuzzParseImages(f *testing.F) {
	for _, images := range testfile.Glob(f, "testdata/images/*.json") {
		f.Add(string(images))
	}

	f.Fuzz(func(_ *testing.T, text string) {
		if _, err := published.ParseImages(text); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
