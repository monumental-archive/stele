package policyfile_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/policyfile"
)

// adoptionPolicy loads one policy example of docs/adoption.md, by its
// tag: a policy the guide teaches and the loader refuses is a red build,
// never drift (stele#131/#132).
func adoptionPolicy(t *testing.T, tag string) *policyfile.Document {
	t.Helper()

	d, err := policyfile.Load([]byte(clitest.Fence(t, "../../docs/adoption.md", "json "+tag)))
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

// TestAdoptionSingleRepositoryDeclaresOnlyItsBuild: what one repository
// writes to verify its own releases asks it for nothing else.
func TestAdoptionSingleRepositoryDeclaresOnlyItsBuild(t *testing.T) {
	t.Parallel()

	d := adoptionPolicy(t, "policy-single")

	if d.Build == nil || len(d.Build.Refs) == 0 {
		t.Errorf("the single repository's example does not say where it builds: %+v", d)
	}

	if d.Source != nil || d.Trust.Verdict != nil || d.Trust.Decision != nil || audits(d) {
		t.Errorf("the single repository's example declares more than its build: %+v", d)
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

// audits reports whether the document declares any section only an audit
// or a release derivation reads.
func audits(d *policyfile.Document) bool {
	return d.Evidence != nil || d.Published != nil || d.Tags != nil || d.Chains != nil || d.Permissions != nil ||
		d.SignerCertificates != nil || d.Population != nil || d.BlastRadius != nil || d.DebtFile != nil
}
