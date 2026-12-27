// The derived inputs of `verify release` and `verify vsa` (stele#447):
// a published release verified from what a consumer knows — the
// repository, the tag and the policy. The signing pins and the
// release's own statement of what it shipped are read by the ONE
// derivation the deep corpus walk uses (assert.PinRoots.Resolve,
// assert.EvidencePolicy.DeriveRelease), never a copy of it. Where the
// policy says nothing of how a release states its contents, what the forge
// lists is read instead (assert.ListedRelease). A flag
// that is given is used exactly as it always was; only an absent one
// is derived, and every derived value is printed, so a run states what
// it verified against.

package verifycmd

import (
	"context"
	"fmt"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/placeholder"
)

// checkedTags is the tag resolver a run reads a tag's commit through: the
// same git session the deep walk reads tags with (stele#384), checked and
// fetched only if something needs one — the release's own commit, or a
// pin that is one. The check is the refusal openFullDepth makes up front.
type checkedTags struct {
	s *gitfetch.Session
}

func (c *checkedTags) TagCommit(ctx context.Context, owner, repo, tag string) (string, error) {
	if err := c.s.Check(ctx); err != nil {
		return "", err
	}

	return c.s.TagCommit(ctx, owner, repo, tag)
}

// subjectsDerived and sbomsDerived report which inputs the run reads
// from the release rather than from a flag.
func (va *verifyArgs) subjectsDerived() bool {
	return va.subjects == ""
}

func (va *verifyArgs) sbomsDerived() bool {
	return va.mode == modeRelease && va.p.Trust.Decision != nil && va.sboms == ""
}

// derive fills every absent input of a release or vsa run from the
// release itself, printing each value it derived. The commit the tag
// points at is always read: it is git's to say, so no flag states it.
func (va *verifyArgs) derive(ctx context.Context, e *verifyEnv, out *command.Latch) error {
	// One view of the release for both derivations, so what the pins
	// read the contract does not read again (stele#579).
	rel := assert.NewReleaseView(e.NewForge(), va.coords.Owner, va.coords.Repo, va.tag)

	tags, closeTags := e.newPinTags(out.Logf)

	defer func() {
		if cerr := closeTags(); cerr != nil {
			out.Logf("verify: %v", cerr)
		}
	}()

	if va.signerPin == "" || va.machineryPin == "" {
		if err := va.derivePins(ctx, tags, rel, out); err != nil {
			return fmt.Errorf("verify: the signing pins of %s: %w", rel, err)
		}
	}

	//mutants:equivalent conditional_binary 5 == <= the one other mode that derives sorts after it
	if va.mode == modeRelease {
		var err error
		if va.commit, err = tags.TagCommit(ctx, va.coords.Owner, va.coords.Repo, va.tag); err != nil {
			return fmt.Errorf("verify: the commit %s points at: %w", rel, err)
		}

		out.Logf("verify: %s is commit %s", va.tag, va.commit)
	}

	if !va.subjectsDerived() && !va.sbomsDerived() {
		return nil
	}

	in, err := va.shipped(ctx, rel, out)
	if err != nil {
		return err
	}

	if va.subjectsDerived() {
		// Asked about one release by name, the answer is never a pass over
		// nothing. A walk over every release has no such question.
		if len(in.Contents.Subjects) == 0 {
			return fmt.Errorf("verify: %s lists no artifact, so there is nothing to verify", rel)
		}

		va.contents, va.carried = in.Contents, in.Carried
		for _, s := range va.contents.Subjects {
			out.Logf("verify: derived subject %s  %s", s.SHA256, s.Name)
		}
	}

	if va.sbomsDerived() {
		va.sbomList = in.SBOMs.Assets
		for _, s := range va.sbomList {
			out.Logf("verify: derived SBOM asset %s  %s", s.SHA256, s.Name)
		}

		// An explicit plan is used as given; only an absent one is the
		// release's own.
		if va.inventories == "" {
			va.inventoryList = in.SBOMs.Planned
			for _, s := range va.inventoryList {
				out.Logf("verify: derived planned inventory %s  %s", s.SHA256, s.Name)
			}
		}
	}

	return nil
}

// shipped is what the release states of itself, where the policy says how
// it does, and what the forge lists where the policy does not.
func (va *verifyArgs) shipped(
	ctx context.Context, rel *assert.ReleaseView, out *command.Latch,
) (*assert.ReleaseInputs, error) {
	if va.evidence == nil {
		in, err := assert.ListedRelease(ctx, rel, va.p.Build)
		if err != nil {
			return nil, fmt.Errorf("verify: %w", err)
		}

		return in, nil
	}

	in, err := va.evidence.DeriveRelease(ctx, rel, func(format string, args ...any) {
		out.Logf("verify: "+format, args...)
	})
	if err != nil {
		return nil, fmt.Errorf("verify: what %s shipped: %w", rel, err)
	}

	return in, nil
}

// derivePins resolves the absent pins through the walk's resolution.
func (va *verifyArgs) derivePins(
	ctx context.Context, tags assert.TagResolver, rel *assert.ReleaseView, out *command.Latch,
) error {
	var verifierWorkflow placeholder.Repository
	if va.p.Trust.Verdict != nil {
		verifierWorkflow = *va.p.Trust.Verdict.VerifierWorkflow
	}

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

	if va.signerPin == "" {
		va.signerPin = pins.Signer
		out.Logf("verify: derived --signer-digest %s", va.signerPin)
	}

	if va.machineryPin == "" {
		va.machineryPin = pins.Machinery
		out.Logf("verify: derived --machinery-digest %s", va.machineryPin)
	}

	return nil
}
