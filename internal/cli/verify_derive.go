// The derived inputs of `verify release` and `verify vsa` (stele#447):
// a published release verified from what a consumer knows — the
// repository, the tag and the policy. The signing pins and the
// release's own statement of what it shipped are read by the ONE
// derivation the deep corpus walk uses (assert.PinRoots.Resolve,
// assert.EvidencePolicy.DeriveRelease), never a copy of it. A flag
// that is given is used exactly as it always was; only an absent one
// is derived, and every derived value is printed, so a run states what
// it verified against.

package cli

import (
	"context"
	"fmt"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/placeholder"
)

// checkedTags is the tag resolver pins resolve through: the same git
// session the deep walk reads tags with (stele#384), checked and
// fetched only if a pin needs a tag's commit — the two-hop topology
// never does, and no topology needs a second. The check is the refusal
// openFullDepth makes up front.
type checkedTags struct {
	s *gitfetch.Session
}

func (c *checkedTags) TagCommit(ctx context.Context, owner, repo, tag string) (string, error) {
	if err := c.s.Check(ctx); err != nil {
		return "", err
	}

	return c.s.TagCommit(ctx, owner, repo, tag)
}

// contractSources is the one composition of where a release's
// evidence contract is read from — the walk's and the verb's.
func contractSources(ev *assert.EvidencePolicy) assert.Sources {
	return assert.Sources{
		assert.ManifestSource{Policy: ev, Asset: *ev.ManifestAsset},
		assert.WorkflowSource{Policy: ev},
	}
}

// subjectsDerived and sbomsDerived report which inputs the run reads
// from the release rather than from a flag.
func (va *verifyArgs) subjectsDerived() bool {
	//mutants:equivalent conditional_binary 9 == <= no string sorts before the empty one
	return va.subjects == ""
}

func (va *verifyArgs) sbomsDerived() bool {
	//mutants:equivalent conditional_binary 35 == <= no string sorts before the empty one
	return va.mode == modeRelease && va.sboms == ""
}

// derive fills every absent input of a release or vsa run from the
// release itself, printing each value it derived.
func (va *verifyArgs) derive(ctx context.Context, e *env, out *latch) error {
	// One view of the release for both derivations, so what the pins
	// read the contract does not read again (stele#579).
	rel := assert.NewReleaseView(e.newForge(), va.coords.Owner, va.coords.Repo, va.tag)

	//mutants:equivalent conditional_binary 5 == <= no string sorts before the empty one
	//mutants:equivalent conditional_binary 27 == <= no string sorts before the empty one
	if va.signerPin == "" || va.machineryPin == "" {
		if err := va.derivePins(ctx, e, rel, out); err != nil {
			return fmt.Errorf("verify: the signing pins of %s: %w", rel, err)
		}
	}

	if !va.subjectsDerived() && !va.sbomsDerived() {
		return nil
	}

	logf := func(format string, args ...any) { out.logf("verify: "+format, args...) }

	in, err := va.evidence.DeriveRelease(ctx, rel, contractSources(va.evidence), logf)
	if err != nil {
		return fmt.Errorf("verify: what %s shipped: %w", rel, err)
	}

	if va.subjectsDerived() {
		va.subjectList = in.Subjects
		for _, s := range va.subjectList {
			out.logf("verify: derived subject %s  %s", s.SHA256, s.Name)
		}
	}

	if va.sbomsDerived() {
		va.sbomList = in.SBOMs.Assets
		for _, s := range va.sbomList {
			out.logf("verify: derived SBOM asset %s  %s", s.SHA256, s.Name)
		}

		// An explicit plan is used as given; only an absent one is the
		// release's own.
		//mutants:equivalent conditional_binary 6 == <= no string sorts before the empty one
		if va.inventories == "" {
			va.inventoryList = in.SBOMs.Planned
			for _, s := range va.inventoryList {
				out.logf("verify: derived planned inventory %s  %s", s.SHA256, s.Name)
			}
		}
	}

	return nil
}

// derivePins resolves the absent pins through the walk's resolution.
func (va *verifyArgs) derivePins(ctx context.Context, e *env, rel *assert.ReleaseView, out *latch) error {
	var verifierWorkflow placeholder.Repository
	if va.p.Trust.Verdict != nil {
		verifierWorkflow = *va.p.Trust.Verdict.VerifierWorkflow
	}

	tags, closeTags := e.newPinTags(out.logf)

	defer func() {
		if cerr := closeTags(); cerr != nil {
			out.logf("verify: %v", cerr)
		}
	}()

	roots, err := assert.NewPinRoots(tags, verifierWorkflow, *va.p.Trust.Provenance.SignerWorkflow)
	if err != nil {
		return err
	}

	// The release workflow is the publisher's declaration
	// (stele#448): read from the evidence section where one is
	// declared, and refused by name at resolution where it is needed
	// and absent.
	if va.evidence != nil {
		roots.Publish = va.evidence.Publish
	}

	pins, err := roots.Resolve(ctx, rel)
	if err != nil {
		return err
	}

	//mutants:equivalent conditional_binary 5 == <= no string sorts before the empty one
	if va.signerPin == "" {
		va.signerPin = pins.Signer
		out.logf("verify: derived --signer-digest %s", va.signerPin)
	}

	//mutants:equivalent conditional_binary 5 == <= no string sorts before the empty one
	if va.machineryPin == "" {
		va.machineryPin = pins.Machinery
		out.logf("verify: derived --machinery-digest %s", va.machineryPin)
	}

	return nil
}
