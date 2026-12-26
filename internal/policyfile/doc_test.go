package policyfile_test

import (
	"os"
	"regexp"
	"testing"

	"github.com/monumental-archive/stele/internal/policyfile"
)

// adoptionPolicy loads the one `json <tag>` fence in docs/adoption.md
// (the chain/doc_test.go pattern): a policy the guide teaches and the
// loader refuses is a red build, never drift (stele#131/#132). Exactly
// one must exist, so deleting an example cannot silently pass.
func adoptionPolicy(t *testing.T, tag string) *policyfile.Document {
	t.Helper()

	doc, err := os.ReadFile("../../docs/adoption.md")
	if err != nil {
		t.Fatalf("reading the adopter guide: %v", err)
	}

	matches := regexp.MustCompile("(?s)```json "+tag+"\n(.*?)```").FindAllSubmatch(doc, -1)
	if len(matches) != 1 {
		t.Fatalf("found %d %s example(s), want exactly one", len(matches), tag)
	}

	d, err := policyfile.Load(matches[0][1])
	if err != nil {
		t.Fatalf("the %s example is refused by Load: %v", tag, err)
	}

	return d
}

// TestAdoptionFloorIsTheMinimum: the floor declares nothing the guide
// says an adopter may omit.
func TestAdoptionFloorIsTheMinimum(t *testing.T) {
	t.Parallel()

	d := adoptionPolicy(t, "policy-floor")

	if d.Build != nil || d.Source != nil || d.Trust.Verdict != nil || d.Trust.Decision != nil || audits(d) {
		t.Errorf("the floor declares sections the guide says it omits: %+v", d)
	}
}

// TestAdoptionVerifierNeedsNoAuditSection: the verifier's example
// carries what verifying reads and nothing an audit walks.
func TestAdoptionVerifierNeedsNoAuditSection(t *testing.T) {
	t.Parallel()

	d := adoptionPolicy(t, "policy-verifier")

	if d.Build == nil || d.Source == nil || d.Trust.Verdict == nil {
		t.Errorf("the verifier example omits a section a verify mode needs: %+v", d)
	}

	if audits(d) {
		t.Errorf("the verifier example declares an audit section: %+v", d)
	}
}

// TestAdoptionAuditorDeclaresWhatItWalks: the auditing example carries
// the sections the guide's audit commands read.
func TestAdoptionAuditorDeclaresWhatItWalks(t *testing.T) {
	t.Parallel()

	d := adoptionPolicy(t, "policy-auditor")

	if d.Evidence == nil || d.Population == nil || d.Chains == nil || d.Source == nil {
		t.Errorf("the auditing example omits a section its audits read: %+v", d)
	}
}

// TestAdoptionReleaseAuditorAddsOnlyAStart: auditing one repository takes
// what verifying one release takes, and the release it starts from.
func TestAdoptionReleaseAuditorAddsOnlyAStart(t *testing.T) {
	t.Parallel()

	d := adoptionPolicy(t, "policy-release-auditor")

	if d.Build == nil || d.ReleasesFrom["widget"] != "v1.0.0" {
		t.Errorf("the example omits what its audit reads: %+v", d)
	}

	if d.Source != nil || d.Trust.Verdict != nil || d.Trust.Decision != nil || audits(d) {
		t.Errorf("the example declares a section its audit does not need: %+v", d)
	}
}

// audits reports whether the document declares any section only an audit
// or a release derivation reads.
func audits(d *policyfile.Document) bool {
	return d.Evidence != nil || d.Published != nil || d.Tags != nil || d.Chains != nil || d.Permissions != nil ||
		d.SignerCertificates != nil || d.Population != nil || d.BlastRadius != nil || d.DebtFile != nil
}
