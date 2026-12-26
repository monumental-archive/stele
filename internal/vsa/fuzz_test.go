// Fuzz target for the verification summary reader: a summary is another
// verifier's word. The seed is one the attestation store held for a
// release image.

package vsa_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/vsa"
)

func FuzzVSAParse(f *testing.F) {
	f.Add(recorded(f))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := vsa.Parse(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
