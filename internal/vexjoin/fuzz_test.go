// Fuzz targets for the two readings of a triage decision (#510): one is
// typed by hand, the other published by whatever tool a release used.
// Each reading is seeded with a real document of both kinds, because
// they share one reader and differ in what they refuse.

package vexjoin_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/testfile"
	"github.com/monumental-archive/stele/internal/vexjoin"
)

// addDecisions seeds a target with a hand-written decision and with a
// document a release published. The first is shared with
// internal/vexsubjects rather than copied: one capture, one record.
func addDecisions(f *testing.F) {
	f.Helper()

	f.Add(testfile.Read(f, "../vexsubjects/testdata/plan/RUSTSEC-2021-0127.openvex.json"))
	f.Add(testfile.Read(f, "testdata/edtf-1.3.4.vex.openvex.jsonl"))
}

func FuzzVexjoinParse(f *testing.F) {
	addDecisions(f)

	f.Fuzz(func(_ *testing.T, data []byte) {
		if err := vexjoin.Parse(&vexjoin.Decisions{}, data, "fuzz.openvex.json"); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzParsePublished(f *testing.F) {
	addDecisions(f)

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := vexjoin.ParsePublished(&vexjoin.Decisions{}, data, "fuzz.openvex.json"); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
