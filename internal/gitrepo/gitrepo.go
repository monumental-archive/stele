// Package gitrepo reads and writes a local git directory by shelling
// out to git — the one tool that already owns the object store, in a
// repository the CALLER fetched: which refs exist locally is
// orchestration (the workflow's fetch, the audit's clone), and this
// package refuses to network on its own. A walk reads a chain.History,
// taken whole by Snapshot before it starts. Note bytes come from
// cat-file on the note blob, never from `git notes show`, because the
// ledger's noteSha256 covers the blob exactly as stored.
package gitrepo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/monumental-archive/stele/internal/proc"
)

// remoteReach are the git variables a spawned git inherits: the ones
// that say how to reach a remote, which the machine stele runs on
// decides. A name ends in "="; a family of names is its prefix.
//
// A constant, never git's own answer read at run time: what reaches
// git must not depend on the git it reaches.
func remoteReach() []string {
	return []string{
		"GIT_ALLOW_PROTOCOL=",
		"GIT_ASKPASS=",
		"GIT_EXEC_PATH=",
		"GIT_SSH=",
		"GIT_TERMINAL_PROMPT=",
		"GIT_HTTP_",
		"GIT_PROXY_",
		"GIT_SSH_",
		"GIT_SSL_",
	}
}

// Env renders the environment for a spawned git: the process
// environment minus every GIT_* variable except those that say how to
// reach a remote (remoteReach), with global and system config pinned
// to /dev/null and lazy fetching refused, plus the caller's extras.
// Every git this package or its tests spawn runs under it; nothing
// else builds a git environment.
//
// A git variable is dropped because it is git's, never because it is
// known to do harm (stele#675): each release may add one, and each may
// change an answer or a record. Under a git hook an inherited GIT_DIR
// points a child git at the hook's repository, where `-C dir` must be
// the ONE way it finds its own; GIT_CONFIG_COUNT carries configuration
// past the /dev/null pins; GIT_SHALLOW_FILE changes the history a
// signed walk reports; GIT_COMMITTER_NAME signs a permanent ledger
// with a name nobody gave; GIT_TRACE writes on the stderr an answer is
// read from. A caller that means to set one passes it as an extra.
// Every variable that is not git's passes: PATH, HOME, the proxies,
// the certificates, SSH_AUTH_SOCK.
//
// Lazy fetching is the one way a READ networks: in a partial clone, a
// command that touches an object the fetch withheld asks the promisor
// remote for it on demand. Measured on a commits-only fetch
// (stele#384): `git log` and `git show -s` reach for the tip's tree,
// so without this a read would quietly download source this package
// never asked for. With it, those reads answer from the commits alone
// and anything that truly needs a withheld object refuses instead.
// Explicit fetches and pushes are unaffected.
func Env(extra ...string) []string {
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, "GIT_") &&
			!slices.ContainsFunc(remoteReach(), func(name string) bool { return strings.HasPrefix(kv, name) })
	})

	env = append(env, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_NO_LAZY_FETCH=1")

	return append(env, extra...)
}

// Repo is one local git directory. It holds no notes ref: a repository
// has one ledger per protected branch, so every read of one names it.
type Repo struct {
	dir string
}

var revRE = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Open validates that dir is a git repository. It refuses a directory
// git does not recognise — a walk over nothing must not report an empty
// chain.
func Open(ctx context.Context, dir string) (*Repo, error) {
	r := &Repo{dir: dir}
	if _, err := r.git(ctx, "rev-parse", "--git-dir"); err != nil {
		return nil, fmt.Errorf("gitrepo: %s is not a git repository: %w", dir, err)
	}

	return r, nil
}

// Tip resolves a fully qualified ref to its commit.
func (r *Repo) Tip(ctx context.Context, ref string) (string, error) {
	out, err := r.git(ctx, "rev-parse", "--verify", ref+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("gitrepo: resolve %s: %w", ref, err)
	}

	rev := strings.TrimSpace(string(out))
	if !revRE.MatchString(rev) {
		return "", fmt.Errorf("gitrepo: %s resolved to %q, not a commit", ref, rev)
	}

	return rev, nil
}

// IsAncestor reports whether rev is an ancestor of (or equal to) the
// commit ref names. git's exit status 1 is the false answer; any
// other failure is a real error, kept distinct so an object-store
// problem can never read as "not on the branch".
func (r *Repo) IsAncestor(ctx context.Context, rev, ref string) (bool, error) {
	_, err := r.git(ctx, "merge-base", "--is-ancestor", rev, ref)
	if err == nil {
		return true, nil
	}

	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return false, nil
	}

	return false, fmt.Errorf("gitrepo: ancestry of %s in %s: %w", rev, ref, err)
}

// Parents returns every parent of rev, first-parent first — the
// provenance predicate records full ancestry, not just the walk edge.
func (r *Repo) Parents(ctx context.Context, rev string) ([]string, error) {
	out, err := r.git(ctx, "rev-list", "--parents", "-n1", rev)
	if err != nil {
		return nil, fmt.Errorf("gitrepo: parents of %s: %w", rev, err)
	}

	self, parents, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	if self != rev {
		return nil, fmt.Errorf("gitrepo: rev-list for %s returned %q", rev, out)
	}

	return strings.Fields(parents), nil
}

// CommitTime returns rev's committer time in strict ISO 8601 — the
// contemporaneity fact the provenance records.
func (r *Repo) CommitTime(ctx context.Context, rev string) (string, error) {
	out, err := r.git(ctx, "show", "-s", "--format=%cI", rev+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("gitrepo: commit time of %s: %w", rev, err)
	}

	return strings.TrimSpace(string(out)), nil
}

// CommitterIdent proves a usable committer identity exists in the
// repository's local config — the storage contract chain links are
// committed under. Named refusal, not a bare exit 128 downstream.
func (r *Repo) CommitterIdent(ctx context.Context) error {
	if _, err := r.git(ctx, "var", "GIT_COMMITTER_IDENT"); err != nil {
		return fmt.Errorf("gitrepo: no usable committer identity in the repository config: %w", err)
	}

	return nil
}

// Clone prepares a scratch repository at dir and fetches the branch
// under attestation and the ledger the policy names, from remote,
// under the committer identity given.
//
// This exists so the refs a run needs are derived from the POLICY
// that names them rather than restated by whoever prepared the tree.
// A caller that hardcodes a notes ref in a fetch refspec has written
// a second copy of a value the engine already reads, and the two go
// out of step silently: the emitter looks for a ledger the fetch
// never brought down, and founds a new chain instead of extending
// one.
//
// The two refs are separate parameters because their absence means
// different things, and a strict fetch of both conflates them: the
// branch must exist — attesting a branch the remote does not have is
// an error — but a remote WITHOUT the ledger ref is a repository
// whose chain has not been founded yet (the genesis run), which is
// data the engine judges, never a fetch failure. One fetch refspec
// over both refs hard-fails genesis on every fresh repository.
//
// The identity is a parameter for the same reason it is not a
// default. Every note this run writes lands in a world-readable
// ledger permanently, so who authored it is a decision, and a
// scratch tree has no ambient identity to inherit.
//
// Networking is never implicit: this is the one entry point that
// reaches a remote, and a run that does not call it does not network.
func Clone(ctx context.Context, dir, remote, token, name, email, branch, notesRef string) (*Repo, error) {
	switch {
	//mutants:equivalent conditional_binary 7 == <= no string sorts before the empty one
	case remote == "":
		return nil, errors.New("gitrepo: a remote is required to clone")
	//mutants:equivalent conditional_binary 7 == <= no string sorts before the empty one
	//mutants:equivalent conditional_binary 21 == <= no string sorts before the empty one
	case name == "" || email == "":
		return nil, errors.New("gitrepo: a committer name and email are required — every note this writes" +
			" carries its author into a permanent ledger")
	case !strings.HasPrefix(branch, "refs/"):
		return nil, fmt.Errorf("gitrepo: branch %q is not fully qualified", branch)
	case !strings.HasPrefix(notesRef, "refs/"):
		return nil, fmt.Errorf("gitrepo: notes ref %q is not fully qualified", notesRef)
	}

	// The scratch repository is the engine's to materialize: every
	// command this package runs is `git -C dir`, which chdirs before
	// init could create anything, and a caller-made directory would be
	// the same restated preparation --clone exists to remove. It is
	// BARE because nothing here reads a checkout — every read is
	// plumbing against the object store — and with no checked-out
	// branch, git's refusal to fetch into the current branch has
	// nothing to collide with, whatever the policy names.
	// Group-traversable, world-closed — the same posture as every
	// directory this module creates.
	const scratchDirPerm = 0o750

	if err := os.MkdirAll(dir, scratchDirPerm); err != nil {
		return nil, fmt.Errorf("gitrepo: creating scratch dir %s: %w", dir, err)
	}

	r := &Repo{dir: dir}
	if _, err := r.git(ctx, "init", "-q", "--bare", dir); err != nil {
		return nil, fmt.Errorf("gitrepo: init %s: %w", dir, err)
	}

	for _, cfg := range []struct{ key, value string }{{"user.name", name}, {"user.email", email}} {
		if _, err := r.git(ctx, "config", cfg.key, cfg.value); err != nil {
			return nil, fmt.Errorf("gitrepo: config %s: %w", cfg.key, err)
		}
	}

	// Forced refspecs: the scratch tree is disposable, so a fetch that
	// would not fast-forward is not a conflict to resolve but a stale
	// local ref to overwrite. The branch fetch is strict — a branch
	// the remote does not have is an error in its own right.
	if _, err := r.gitAuth(ctx, remote, token, "fetch", "-q", remote, "+"+branch+":"+branch); err != nil {
		return nil, fmt.Errorf("gitrepo: fetching %s from %s: %w", branch, remote, err)
	}

	if err := r.fetchFounded(ctx, remote, token, notesRef); err != nil {
		return nil, err
	}

	return r, nil
}

// fetchFounded fetches the ledger if the remote has it: absence is the
// unfounded chain the genesis run exists to found, judged by the
// engine — never a fetch failure. The probe is ls-remote, asked
// deterministically (empty output IS the answer), not a parse of a
// strict fetch's error text.
func (r *Repo) fetchFounded(ctx context.Context, remote, token, notesRef string) error {
	listed, err := r.gitAuth(ctx, remote, token, "ls-remote", "--refs", remote, notesRef)
	if err != nil {
		return fmt.Errorf("gitrepo: probing %s on %s: %w", notesRef, remote, err)
	}

	//mutants:equivalent conditional_binary 5 == <= a length is never negative
	if len(listed) == 0 {
		return nil
	}

	if _, err := r.gitAuth(ctx, remote, token, "fetch", "-q", remote, "+"+notesRef+":"+notesRef); err != nil {
		return fmt.Errorf("gitrepo: fetching %s from %s: %w", notesRef, remote, err)
	}

	return nil
}

// gitAuth runs one network subcommand against remote. With a token, the
// credential reaches git through AuthEnv alone — its environment
// configuration, never an argument, so the arguments a failed command
// prints carry none (stele#395). Anonymous (file-protocol remotes,
// tests) the command runs exactly as any other.
func (r *Repo) gitAuth(ctx context.Context, remote, token string, args ...string) ([]byte, error) {
	//mutants:equivalent conditional_binary 5 == <= no string sorts before the empty one
	if token == "" {
		return r.git(ctx, args...)
	}

	return r.run(ctx, AuthEnv(remote, token), nil, args...)
}

// git runs one subcommand against the repository with a hermetic
// environment: no user config, no system config — a verifier's read
// of the object store must not vary with the operator's dotfiles.
func (r *Repo) git(ctx context.Context, args ...string) ([]byte, error) {
	return r.run(ctx, nil, nil, args...)
}

// gitIn is git with bytes on stdin — how note content reaches
// `notes add -F -` without ever transiting a string variable that
// could normalise it.
func (r *Repo) gitIn(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	return r.run(ctx, nil, bytes.NewReader(stdin), args...)
}

// run is the one spawn: git in the repository, under the hermetic
// environment plus extra, reading stdin, or nothing when it is nil. A
// failure names the arguments — they are what makes it diagnosable, and
// no argument carries a credential — then git's own words.
func (r *Repo) run(ctx context.Context, extra []string, stdin io.Reader, args ...string) ([]byte, error) {
	full := append([]string{"-C", r.dir}, args...)

	// The argument vector is built from validated inputs and this
	// package's own literals; git is the fixed executable. gosec's
	// G204 fires on any variable argv — the rule is doing its job,
	// and this is the reviewed exception.
	//nolint:gosec // fixed executable, validated args
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = Env(extra...)

	var stdout, stderr bytes.Buffer

	cmd.Stdin = stdin
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := proc.Run(ctx, cmd); err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}

	return stdout.Bytes(), nil
}
