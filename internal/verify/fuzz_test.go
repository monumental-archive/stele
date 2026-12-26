package verify_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/testfile"
	"github.com/monumental-archive/stele/internal/verify"
)

// FuzzReadDecision reads a release decision under a policy and for a tag
// that vary with it: the statement is another job's, the tag is a
// caller's, and what the policy asks of a decision is each organisation's
// own. The seeds are two recorded decisions, a release's and a stream's,
// which names no tag, each with what its organisation's policy asked.
func FuzzReadDecision(f *testing.F) {
	const (
		predicateType = "https://monumental-archive.github.io/attestations/release-decision/v1"
		conclusion    = "OPEN"
	)

	f.Add(testfile.Read(f, "testdata/decisions/release.json"), "v0.29.3", predicateType, conclusion)
	f.Add(testfile.Read(f, "testdata/decisions/stream.json"), "", predicateType, conclusion)

	f.Fuzz(func(_ *testing.T, statement []byte, tag, wantType, wantConclusion string) {
		var asked policy.Trust
		if wantType != "" { // no type is a policy that asks for no decision
			asked.Decision = &policy.DecisionTrust{PredicateType: &wantType, RequiredConclusion: &wantConclusion}
		}

		if _, err := verify.ReadDecision(&policy.Policy{Trust: &asked}, statement, tag); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

// FuzzLoadTrustAdapter reads a trusted root and builds the verifier over
// it. The seed is the recorded root the trust package's own target reads.
func FuzzLoadTrustAdapter(f *testing.F) {
	f.Add(testfile.Read(f, "../trust/testdata/trusted-root-seed.json"))

	f.Fuzz(func(_ *testing.T, rootJSON []byte) {
		if _, err := verify.LoadTrustAdapter(rootJSON); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
