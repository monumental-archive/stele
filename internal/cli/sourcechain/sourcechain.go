// Package sourcechain is the source history and the source verdict that
// `stele assert`, `emit` and `verify` read: a clone's tags and the
// verified chains of its protected branches, and the one read of a
// published source verdict held against both.
//
// It wires the engine for those commands and judges nothing itself: a
// link and a verdict are judged by internal/verify, a tag's signature by
// internal/trust.
package sourcechain

import (
	"context"
	"fmt"
	"regexp"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// Git is what a source verdict reads from the local clone: the histories
// the chain walks read, and the tag objects.
type Git interface {
	verify.HistorySource
	Tags
}

// Tags is the tag half of that read.
type Tags interface {
	TagRefs(ctx context.Context) ([]gitrepo.TagRef, error)
	ResolveTag(ctx context.Context, ref gitrepo.TagRef) (string, *gitrepo.TagObject, error)
}

// Clone is a repository as the walks take their histories from it: one
// snapshot per history asked for.
type Clone struct {
	*gitrepo.Repo
}

// Open opens a local clone for those walks.
func Open(ctx context.Context, dir string) (Clone, error) {
	r, err := gitrepo.Open(ctx, dir)
	if err != nil {
		return Clone{}, err
	}

	return Clone{Repo: r}, nil
}

// HistoryAt implements verify.HistorySource.
func (c Clone) HistoryAt(ctx context.Context, b *policy.ProtectedBranch, start string) (*chain.History, error) {
	return c.Snapshot(ctx, start, *b.NotesRef)
}

// History is one repository's clone and the verified chains of its
// protected branches, bound together so a source verdict is held against
// the tag and the link of the same history.
type History struct {
	tags   Tags
	chains *verify.ProtectedChains
}

// NewHistory binds a clone to the chains read from it. It walks nothing:
// a chain is walked on the first link asked of it.
func NewHistory(
	vp *policy.Policy, r verify.Repository, g Git, bv verify.BundleVerifier, log verify.Logf,
) *History {
	return &History{tags: g, chains: verify.NewProtectedChains(vp, r, g, bv, log)}
}

// Histories serves, per repository, the fetched clone and its verified
// chains together.
type Histories interface {
	History(ctx context.Context, r verify.Repository) (*History, error)
}

// ReadVerdict is the one read of a published source verdict: `verify
// source-vsa`, `emit vsa` and the corpus walk's full depth all run it.
// The tag is resolved to its commit in the clone, and the envelope held
// against that commit and the link it was minted from, as the ledgers of
// the protected branches stand now.
func ReadVerdict(
	ctx context.Context,
	vp *policy.Policy, c verify.Coords, pins verify.Pins, h *History, envelope []byte, bv verify.BundleVerifier,
) (*verify.SourceVSAVerdict, error) {
	commit, _, err := FindTag(ctx, h.tags, c.Tag)
	if err != nil {
		return nil, fmt.Errorf("verify: %w", err)
	}

	return verify.SourceVSA(ctx, vp, c, pins, commit, h.chains, envelope, bv)
}

// FindTag reads one tag out of the clone: the commit it points at and
// its tag object (nil for a lightweight tag), through gitrepo's one
// resolution, the same the tag audit reads.
func FindTag(ctx context.Context, g Tags, tag string) (string, *gitrepo.TagObject, error) {
	refs, err := g.TagRefs(ctx)
	if err != nil {
		return "", nil, fmt.Errorf("source verdict: %w", err)
	}

	for _, ref := range refs {
		if ref.Name != tag {
			continue
		}

		target, obj, rerr := g.ResolveTag(ctx, ref)
		if rerr != nil {
			return "", nil, fmt.Errorf("source verdict: %w", rerr)
		}

		return target, obj, nil
	}

	return "", nil, fmt.Errorf("source verdict: tag %s is not in the clone — fetch it", tag)
}

// TagIdentity is the one reading of the tags policy's signer: the
// declared SAN pattern under the declared issuer. The tag audit's
// verifier and the source verdict's tag check both build it here.
func TagIdentity(sanPattern, issuer string) (trust.TagIdentity, error) {
	re, err := regexp.Compile(sanPattern)
	if err != nil {
		return trust.TagIdentity{}, fmt.Errorf("identity pattern: %w", err)
	}

	return trust.TagIdentity{SANPattern: re, Issuer: issuer}, nil
}

// VerifyTagSignature proves one tag signature under the trusted root:
// the real gitsign verification.
func VerifyTagSignature(
	ctx context.Context, rootJSON, payload, sig []byte, id trust.TagIdentity, floor trust.TagFloor,
) (*trust.TagVerdict, error) {
	a, err := verify.LoadTrustAdapter(rootJSON)
	if err != nil {
		return nil, err
	}

	return a.Verifier.VerifyTag(ctx, payload, sig, id, floor)
}
