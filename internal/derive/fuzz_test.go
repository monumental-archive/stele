// Fuzz targets for what the derivation reads of a repository (#510). It
// brings whatever its tags were before it adopted this tool, and the
// namespace they are read in is the caller's; its compatibility records
// are files in no format this tool knows. The tags are the ones the
// package's own tests read, several of them from real repositories, and
// the record is a real one.

package derive_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/derive"
	"github.com/monumental-archive/stele/internal/testfile"
)

func FuzzParseTag(f *testing.F) {
	for _, tag := range []string{
		"v1.2.3",
		"v1.0.0-rc.1",
		"v1.0.0+exp.sha.5114f8",
		"1.2.3",
		"V1.2.3",
		"v",
		"v1.2",
		"v01.2.3",
		"vlatest",
		"v0.9-pre-import",
		"edtf-cli-v1.0.0",
	} {
		f.Add(derive.DefaultTagPrefix, tag)
	}

	f.Add("edtf-core-v", "edtf-core-v1.0.0")

	f.Fuzz(func(_ *testing.T, prefix, tag string) {
		if _, err := derive.ParseTag(prefix, tag); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzCompareRecord(f *testing.F) {
	record := testfile.Read(f, "testdata/release-lab-schema.sql.txt")

	f.Add(record, record)
	f.Add(record, []byte(nil))

	f.Fuzz(func(_ *testing.T, base, now []byte) {
		derive.CompareRecord("schema.sql", base, now) // it refuses nothing; only a panic is a finding
	})
}
