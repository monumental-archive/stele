// This file: staging the ledger — the signing half of a split chain
// emission (stele#390) writes its links where git stores them, so the
// bytes the next link hashes are git's own, and still leaves the
// ledger the repository carries untouched.

package gitrepo

import (
	"context"
	"crypto/rand"
	"fmt"
	"strings"
)

// stagingPrefix is where a staged ledger lives while a run signs
// against it: under refs/notes/ so `git notes --ref` takes it as is.
const stagingPrefix = "refs/notes/stele-staging-"

// StagedLedger is a scratch copy of a ledger. Constructor: Ledger.Stage.
type StagedLedger struct {
	*Ledger
}

// Stage makes a scratch copy of the ledger — a fresh notes ref seeded
// at the ledger's current commit, or absent when the ledger is; one that
// cannot be read is an error, never staged as absent — so a note written
// to the copy is stored by git exactly as the ledger would store it,
// while the ledger ref itself never moves. Discard the copy once the
// staged notes have been read out.
func (l *Ledger) Stage(ctx context.Context) (*StagedLedger, error) {
	staging := stagingPrefix + strings.ToLower(rand.Text())

	found, err := l.repo.refExists(ctx, l.ref)
	if err != nil {
		return nil, err
	}

	// An absent ledger (a chain not yet founded) stages as an absent
	// scratch ref: the first note written creates it.
	if found {
		if _, err := l.repo.git(ctx, "update-ref", staging, l.ref); err != nil {
			return nil, fmt.Errorf("gitrepo: seeding %s from %s: %w", staging, l.ref, err)
		}
	}

	return &StagedLedger{Ledger: &Ledger{repo: l.repo, ref: staging}}, nil
}

// Discard deletes the scratch ref.
func (s *StagedLedger) Discard(ctx context.Context) error {
	// The scratch ref goes even when the run was interrupted.
	if _, err := s.repo.git(context.WithoutCancel(ctx), "update-ref", "-d", s.ref); err != nil {
		return fmt.Errorf("gitrepo: deleting %s: %w", s.ref, err)
	}

	return nil
}
