// This file: the source chains of one repository's protected branches,
// each verified at most once however many commits are looked up in
// them (stele#570). A chain does not change while a run reads it, so a
// caller with many questions about one history asks this value, and
// never the walk.

package verify

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/monumental-archive/stele/internal/policy"
)

// ProtectedChains is the verified chains of the branches the policy
// protects in one repository. A branch is walked on the first lookup
// that needs it, and its verdict or its refusal then stands for every
// later one. Constructor: NewProtectedChains.
type ProtectedChains struct {
	p    *policy.Policy
	repo Repository
	src  HistorySource
	bv   BundleVerifier
	log  Logf
	// walks is what each branch's walk returned, in the policy's
	// order: branches are only ever walked in that order, so the ones
	// walked are a prefix of the ones declared.
	walks []branchWalk
}

// branchWalk is one branch's walk: its verdict, or its refusal.
type branchWalk struct {
	verdict *ChainVerdict
	refusal error
}

// NewProtectedChains binds the chains of one repository to the source
// their histories are taken from, one per branch. It takes none and
// walks nothing.
func NewProtectedChains(
	p *policy.Policy, r Repository, src HistorySource, bv BundleVerifier, log Logf,
) *ProtectedChains {
	return &ProtectedChains{p: p, repo: r, src: src, bv: bv, log: log}
}

// Link finds the verified chain link a new claim about one commit rests
// on. A commit on two protected branches may carry a link in each one's
// ledger, attesting that branch's controls, and the first in the
// policy's order answers. A branch whose walk refused is named only when
// no branch holds one.
func (c *ProtectedChains) Link(ctx context.Context, commit string) (*TipFacts, error) {
	if c.p.Source == nil {
		return nil, errors.New("the policy declares no source section — it protects no branch to find a link on")
	}

	return c.find(ctx, commit, func(*TipFacts) bool { return true },
		fmt.Errorf("commit %s carries no verified chain link on a declared protected branch", commit))
}

// named finds the verified link on one commit that an existing claim
// names by its two halves: the ledger each lives in and the digest of
// the bundle that signed it. Whatever another branch's ledger holds on
// the commit, now or later, is not that link.
func (c *ProtectedChains) named(ctx context.Context, commit string, halves []Ref) (*TipFacts, error) {
	return c.find(ctx, commit, func(link *TipFacts) bool { return slices.Equal(link.halves, halves) },
		fmt.Errorf("it names no link a declared branch's ledger holds on %s", commit))
}

// find returns the first link on one commit, in the policy's order of
// branches, that is the one wanted, or none with every walk that
// refused beside it: the link may be on a branch that could not be
// walked.
func (c *ProtectedChains) find(
	ctx context.Context, commit string, wanted func(*TipFacts) bool, none error,
) (*TipFacts, error) {
	var refused []error

	for i := range c.p.Source.ProtectedBranches {
		walk := c.walk(ctx, i)
		if walk.refusal != nil {
			refused = append(refused, walk.refusal)

			continue
		}

		if link, ok := walk.verdict.Link(commit); ok && wanted(link) {
			return link, nil
		}
	}

	if len(refused) > 0 {
		return nil, fmt.Errorf("%w (walks refused: %w)", none, errors.Join(refused...))
	}

	return nil, none
}

// walk returns the i-th protected branch's walk, running it on the
// first call for that branch. find asks in the policy's order, so
// every earlier branch has been walked.
func (c *ProtectedChains) walk(ctx context.Context, i int) branchWalk {
	if i == len(c.walks) {
		b := &c.p.Source.ProtectedBranches[i]

		verdict, err := c.verify(ctx, b)
		if err != nil {
			err = fmt.Errorf("%s: %w", b.Ref(), err)
		}

		c.walks = append(c.walks, branchWalk{verdict: verdict, refusal: err})
	}

	return c.walks[i]
}

// verify takes one branch's history and walks it.
func (c *ProtectedChains) verify(ctx context.Context, b *policy.ProtectedBranch) (*ChainVerdict, error) {
	h, err := c.src.HistoryAt(ctx, b, b.Ref())
	if err != nil {
		return nil, err
	}

	return Chain(c.p, c.repo, b, h, c.bv, c.log)
}
