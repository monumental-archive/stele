// This file: one ledger of a repository, bound to the notes ref it
// lives in — what a chain emission reads back, writes and pushes. A
// history a walk judges comes from Snapshot, which reads the same ref
// whole.

package gitrepo

import (
	"context"
	"fmt"
	"strings"
)

// Ledger is one notes ref of one repository. Everything it reads,
// writes, fetches and pushes is that ref. Constructor: Repo.Ledger.
type Ledger struct {
	repo *Repo
	ref  string
}

// Ledger binds one notes ref of the repository. The ref need not exist:
// a ledger nobody has founded is an absent ref. A ref that is not fully
// qualified is refused, because git would read it under refs/notes/
// for one command and as given for the next.
func (r *Repo) Ledger(notesRef string) (*Ledger, error) {
	if !strings.HasPrefix(notesRef, "refs/") {
		return nil, fmt.Errorf("gitrepo: notes ref %q is not fully qualified", notesRef)
	}

	return &Ledger{repo: r, ref: notesRef}, nil
}

// Note returns the raw note blob bytes for rev, or nil when no note
// exists there. The blob is read with cat-file so the bytes hashed
// are the bytes stored — `notes show` output is close but not
// contractually identical. It is the read of what git stores now, for
// reading back a note just written; a walk reads its notes from the
// history Snapshot took.
func (l *Ledger) Note(ctx context.Context, rev string) ([]byte, error) {
	out, err := l.repo.git(ctx, "notes", "--ref", l.ref, "list", rev)
	if err != nil {
		// `notes list <obj>` exits 1 with "no note found" — absence,
		// not failure. Anything else is a real error.
		if strings.Contains(err.Error(), "no note found") {
			return nil, nil
		}

		return nil, fmt.Errorf("gitrepo: notes list %s: %w", rev, err)
	}

	blob := strings.TrimSpace(string(out))
	if !revRE.MatchString(blob) {
		return nil, fmt.Errorf("gitrepo: notes list %s returned %q, not a blob id", rev, blob)
	}

	note, err := l.repo.git(ctx, "cat-file", "blob", blob)
	if err != nil {
		return nil, fmt.Errorf("gitrepo: cat-file %s: %w", blob, err)
	}

	return note, nil
}

// AddNote writes note bytes as rev's note, replacing any existing
// one. The bytes STORED are whatever git keeps (`notes add` applies
// stripspace: a trailing newline is normalised on) — which is exactly
// why callers must never hash what they passed in here, only what
// Note reads back out of the object store (.github#434 rule 2). The
// committer identity comes from the repository's local config: who
// signs the ledger commit is the caller's storage contract, not this
// package's.
func (l *Ledger) AddNote(ctx context.Context, rev string, note []byte) error {
	if _, err := l.repo.gitIn(ctx, note, "notes", "--ref", l.ref, "add", "-f", "-F", "-", rev); err != nil {
		return fmt.Errorf("gitrepo: notes add %s: %w", rev, err)
	}

	return nil
}

// DryRunPushNotes proves the notes push CAN land before anything
// irreversible happens (the #236 contract): a dry-run of an unchanged
// ref is "Everything up-to-date" and proves nothing, so a throwaway
// note is added first (exercising the committer identity on the exact
// code path AddNote uses), the advanced ref is dry-run pushed
// (exercising auth and fast-forward server-side), and the ref is
// restored. --dry-run never updates the remote.
func (l *Ledger) DryRunPushNotes(ctx context.Context, remote, token, rev string) error {
	orig, err := l.repo.git(ctx, "rev-parse", l.ref)
	if err != nil {
		return fmt.Errorf("gitrepo: %s is absent — nothing to prove a push against: %w", l.ref, err)
	}

	if _, err := l.repo.gitIn(ctx, []byte("stele preflight — never pushed"),
		"notes", "--ref", l.ref, "add", "-f", "-F", "-", rev); err != nil {
		return fmt.Errorf("gitrepo: could not annotate %s for the push proof: %w", rev, err)
	}

	_, pushErr := l.repo.gitAuth(ctx, remote, token, "push", "-q", "--dry-run", remote, l.ref+":"+l.ref)

	// The ledger ref is put back even when the run was interrupted.
	_, rerr := l.repo.git(context.WithoutCancel(ctx), "update-ref", l.ref, strings.TrimSpace(string(orig)))
	if rerr != nil {
		return fmt.Errorf("gitrepo: restoring %s after the push proof: %w", l.ref, rerr)
	}

	if pushErr != nil {
		return fmt.Errorf("gitrepo: notes push dry-run rejected — the token cannot write %s or the ref moved: %w",
			l.ref, pushErr)
	}

	return nil
}

// FetchNotes force-updates the local notes ref from the remote — the
// refetch half of the append's compare-and-swap loop.
func (l *Ledger) FetchNotes(ctx context.Context, remote, token string) error {
	if _, err := l.repo.gitAuth(ctx, remote, token, "fetch", "-q", remote, "+"+l.ref+":"+l.ref); err != nil {
		return fmt.Errorf("gitrepo: fetch %s: %w", l.ref, err)
	}

	return nil
}

// PushNotes pushes the local notes ref to the remote WITHOUT force —
// the fast-forward requirement is the compare-and-swap: a push that
// lands proves the predecessor this run hashed was still the tail.
func (l *Ledger) PushNotes(ctx context.Context, remote, token string) error {
	if _, err := l.repo.gitAuth(ctx, remote, token, "push", "-q", remote, l.ref+":"+l.ref); err != nil {
		return fmt.Errorf("gitrepo: push %s: %w", l.ref, err)
	}

	return nil
}
