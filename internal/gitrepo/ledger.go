// This file: one ledger of a repository, bound to the notes ref it
// lives in — what a chain emission reads back, writes and pushes. A
// history a walk judges comes from Snapshot, which reads the same ref
// whole.

package gitrepo

import (
	"bytes"
	"context"
	"fmt"
	"strings"
)

// Author is who writes a note. Every note lands in a ledger the world
// reads, for good, so whoever writes one is told who writes it: nothing
// here takes a name or an address from a config, an environment or a
// machine.
type Author struct {
	Name  string
	Email string
}

// env is the author as the environment of the one git command that
// writes as them, which outranks every config. The dates stay git's own.
func (a Author) env() []string {
	return []string{
		"GIT_AUTHOR_NAME=" + a.Name, "GIT_AUTHOR_EMAIL=" + a.Email,
		"GIT_COMMITTER_NAME=" + a.Name, "GIT_COMMITTER_EMAIL=" + a.Email,
	}
}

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
// one, in a ledger commit whose author and committer are the author
// given. The bytes STORED are whatever git keeps (`notes add` applies
// stripspace: a trailing newline is normalised on) — which is exactly
// why callers must never hash what they passed in here, only what
// Note reads back out of the object store (.github#434 rule 2).
func (l *Ledger) AddNote(ctx context.Context, author Author, rev string, note []byte) error {
	if err := l.add(ctx, author, rev, note); err != nil {
		return fmt.Errorf("gitrepo: notes add %s: %w", rev, err)
	}

	return nil
}

// DryRunPushNotes proves the notes push CAN land before anything
// irreversible happens (the #236 contract): a dry-run of an unchanged
// ref is "Everything up-to-date" and proves nothing, so a throwaway
// note is added first (as the author given, on the exact code path
// AddNote uses), the advanced ref is dry-run pushed
// (exercising auth and fast-forward server-side), and the ref is
// restored. --dry-run never updates the remote.
func (l *Ledger) DryRunPushNotes(ctx context.Context, author Author, remote, token, rev string) error {
	orig, err := l.repo.git(ctx, "rev-parse", l.ref)
	if err != nil {
		return fmt.Errorf("gitrepo: %s is absent — nothing to prove a push against: %w", l.ref, err)
	}

	if err := l.add(ctx, author, rev, []byte("stele preflight — never pushed")); err != nil {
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

// add is the one write of a note.
func (l *Ledger) add(ctx context.Context, author Author, rev string, note []byte) error {
	_, err := l.repo.run(ctx, author.env(), bytes.NewReader(note),
		"notes", "--ref", l.ref, "add", "-f", "-F", "-", rev)

	return err
}
