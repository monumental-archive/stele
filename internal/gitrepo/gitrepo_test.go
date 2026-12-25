package gitrepo_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/standin"
)

const notesRef = "refs/notes/commits"

// fixture is one built repository: its directory, the tip commit,
// and the root commit.
type fixture struct {
	dir, tip, root string
}

// repo builds a real repository: two commits on main, a note on the
// tip. Real git is the point — this package IS the git boundary, and
// faking git here would leave the actual seam untested.
func repo(t *testing.T) fixture {
	t.Helper()

	dir := t.TempDir()

	git := func(args ...string) string {
		t.Helper()

		cmd := exec.CommandContext(t.Context(), "git",
			append([]string{"-C", dir}, args...)...)
		cmd.Env = gitrepo.Env(
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
		)

		var out bytes.Buffer

		cmd.Stdout = &out
		cmd.Stderr = &out

		if err := cmd.Run(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out.String())
		}

		return strings.TrimSpace(out.String())
	}

	git("init", "-q", "-b", "main")
	// The note committer identity is repo-local config by contract:
	// the caller prepares the clone, this package only writes.
	git("config", "user.name", "t")
	git("config", "user.email", "t@example.com")

	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}

	git("add", "f")
	git("commit", "-q", "-m", "one")
	root := git("rev-parse", "HEAD")

	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}

	git("add", "f")
	git("commit", "-q", "-m", "two")
	tip := git("rev-parse", "HEAD")

	git("notes", "add", "-m", `{"the":"note"}`, tip)

	return fixture{dir: dir, tip: tip, root: root}
}

// The ledger digest is SHA-256 over the note blob bytes exactly as
// git stores them — trailing newline included. The known answers are
// computed OUTSIDE this module (`printf '{"the":"note"}\n' |
// sha256sum`), because a golden value the implementation computes for
// itself lets both legs drift together: the canon's bash emitter and
// walker each hashed their own reading of the blob, a formatting pass
// rewrote one into command substitution (which strips the trailing
// newline), and every link emitted since points at bytes that exist
// nowhere (.github#434). The stripped-form digest is asserted as the
// named wrong answer so that exact regression has a face here.
const (
	noteRawSHA256      = "e5baf7a0b5edb3dfa1876c1ffdefe15c42fec3a9b941a70b0be5d0cbf2fc7843"
	noteStrippedSHA256 = "09a4e09c68a0c8fd0a304b99f34488f89af722dd639528d2ef938a83554e3b0f"
)

func TestNoteDigestKnownAnswer(t *testing.T) {
	t.Parallel()

	fx := repo(t)

	l := ledgerAt(t, fx.dir)

	note, err := l.Note(t.Context(), fx.tip)
	if err != nil {
		t.Fatalf("Note = %v", err)
	}

	got := fmt.Sprintf("%x", sha256.Sum256(note))
	if got == noteStrippedSHA256 {
		t.Fatalf("Note digest = %s — the newline-stripped form: a string round-trip ate the trailing newline (.github#434)",
			got)
	}

	if got != noteRawSHA256 {
		t.Fatalf("Note digest = %s, want %s (sha256 over the stored blob bytes, trailing newline included)",
			got, noteRawSHA256)
	}
}

func TestRepo(t *testing.T) {
	t.Parallel()

	fx := repo(t)

	r, err := gitrepo.Open(t.Context(), fx.dir)
	if err != nil {
		t.Fatalf("Open = %v", err)
	}

	l := ledgerAt(t, fx.dir)

	got, err := r.Tip(t.Context(), "refs/heads/main")
	if err != nil || got != fx.tip {
		t.Errorf("Tip = %q, %v — want %q", got, err, fx.tip)
	}

	note, err := l.Note(t.Context(), fx.tip)
	if err != nil || string(note) != `{"the":"note"}`+"\n" {
		t.Errorf("Note(tip) = %q, %v — want the raw blob bytes", note, err)
	}

	absent, err := l.Note(t.Context(), fx.root)
	if err != nil || absent != nil {
		t.Errorf("Note(root) = %q, %v — want nil for an unannotated commit", absent, err)
	}
}

func TestRepoRefusals(t *testing.T) {
	t.Parallel()

	fx := repo(t)

	r, err := gitrepo.Open(t.Context(), fx.dir)
	if err != nil {
		t.Fatalf("Open = %v", err)
	}

	t.Run("open on a non-repository", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()

		opened, err := gitrepo.Open(t.Context(), dir)
		if opened != nil || err == nil || !strings.HasPrefix(err.Error(), "gitrepo: "+dir+" is not a git repository: ") {
			t.Errorf("Open = %v, %v, want the named refusal", opened, err)
		}
	})

	t.Run("a ledger on an unqualified notes ref", func(t *testing.T) {
		t.Parallel()

		want := `gitrepo: notes ref "commits" is not fully qualified`

		if l, err := r.Ledger("commits"); err == nil || l != nil || err.Error() != want {
			t.Errorf("Ledger = %v, %v, want %q", l, err, want)
		}

		// Read as given it would be a ref that does not exist: an empty
		// ledger, where the caller named a real one badly.
		notes, found, err := r.ChainNotes(t.Context(), "commits")
		if err == nil || found || notes != nil || err.Error() != want {
			t.Errorf("ChainNotes = %v, %v, %v, want %q", notes, found, err, want)
		}
	})

	t.Run("tip of a missing ref", func(t *testing.T) {
		t.Parallel()

		tip, err := r.Tip(t.Context(), "refs/heads/absent")
		if tip != "" || err == nil || !strings.HasPrefix(err.Error(), "gitrepo: resolve refs/heads/absent: ") {
			t.Errorf("Tip = %q, %v, want no commit and the named refusal", tip, err)
		}
	})

	t.Run("note for a garbage revision", func(t *testing.T) {
		t.Parallel()

		if _, err := ledgerAt(t, fx.dir).Note(t.Context(), "not-a-revision"); err == nil {
			t.Error("Note accepted an implausible revision")
		}
	})
}

// TestEmitSurface covers the write half: parents, commit time,
// ancestry, the note write (stripspace included — the read-back rule
// exists because stored bytes differ from written bytes), and the
// notes fetch/push pair against a real file-protocol remote,
// including the non-fast-forward rejection that is the append's
// compare-and-swap.
func TestEmitSurface(t *testing.T) {
	t.Parallel()

	fx := repo(t)

	r, err := gitrepo.Open(t.Context(), fx.dir)
	if err != nil {
		t.Fatalf("Open = %v", err)
	}

	parents, err := r.Parents(t.Context(), fx.tip)
	if err != nil || len(parents) != 1 || parents[0] != fx.root {
		t.Errorf("Parents(tip) = %v, %v — want exactly the root", parents, err)
	}

	rootParents, err := r.Parents(t.Context(), fx.root)
	if err != nil || len(rootParents) != 0 {
		t.Errorf("Parents(root) = %v, %v — want none", rootParents, err)
	}

	const absent = "0000000000000000000000000000000000000000"

	if _, perr := r.Parents(t.Context(), absent); perr == nil ||
		!strings.HasPrefix(perr.Error(), "gitrepo: parents of "+absent+": ") {
		t.Errorf("Parents of a revision the store does not hold = %v, want the named refusal", perr)
	}

	ct, err := r.CommitTime(t.Context(), fx.tip)
	if err != nil {
		t.Fatalf("CommitTime = %v", err)
	}

	if _, perr := time.Parse(time.RFC3339, ct); perr != nil {
		t.Errorf("CommitTime = %q, not strict ISO 8601: %v", ct, perr)
	}

	none, cerr := r.CommitTime(t.Context(), "not-a-revision")
	if none != "" || cerr == nil || !strings.HasPrefix(cerr.Error(), "gitrepo: commit time of not-a-revision: ") {
		t.Errorf("CommitTime of an implausible revision = %q, %v, want no time and the named refusal", none, cerr)
	}

	ancestor, err := r.IsAncestor(t.Context(), fx.root, "refs/heads/main")
	if err != nil || !ancestor {
		t.Errorf("IsAncestor(root, main) = %v, %v — want true", ancestor, err)
	}
}

// TestAnAnnotatedTagReadsAsItsCommit: a ref may name a tag object, and
// both reads answer for the commit under it.
func TestAnAnnotatedTagReadsAsItsCommit(t *testing.T) {
	t.Parallel()

	src := gittest.New(t)
	commit := src.Commit("feat: tagged")
	src.Annotated("v1.0.0", commit, "release-mint[bot]", false)

	r := openAt(t, src.Dir)

	if tip, err := r.Tip(t.Context(), "refs/tags/v1.0.0"); err != nil || tip != commit {
		t.Errorf("Tip = %q, %v, want %q", tip, err, commit)
	}

	want, err := r.CommitTime(t.Context(), commit)
	if err != nil {
		t.Fatalf("CommitTime = %v", err)
	}

	if got, err := r.CommitTime(t.Context(), "refs/tags/v1.0.0"); err != nil || got != want {
		t.Errorf("CommitTime = %q, %v, want %q", got, err, want)
	}
}

func TestIsAncestorFalseAndError(t *testing.T) {
	t.Parallel()

	fx := repo(t)

	r, err := gitrepo.Open(t.Context(), fx.dir)
	if err != nil {
		t.Fatalf("Open = %v", err)
	}

	// A commit on a side branch is not an ancestor of main.
	git := gitCmd(t, fx.dir)
	git("checkout", "-q", "-b", "side", fx.root)

	if werr := os.WriteFile(filepath.Join(fx.dir, "s"), []byte("side"), 0o600); werr != nil {
		t.Fatal(werr)
	}

	git("add", "s")
	git("commit", "-q", "-m", "side")
	side := git("rev-parse", "HEAD")

	ancestor, err := r.IsAncestor(t.Context(), side, "refs/heads/main")
	if err != nil || ancestor {
		t.Errorf("IsAncestor(side, main) = %v, %v — want false without error", ancestor, err)
	}

	const absent = "0000000000000000000000000000000000000000"

	ancestor, err = r.IsAncestor(t.Context(), absent, "refs/heads/main")
	if ancestor || err == nil || !strings.HasPrefix(err.Error(), "gitrepo: ancestry of "+absent+" in refs/heads/main: ") {
		t.Errorf("IsAncestor(absent, main) = %v, %v, want the named refusal", ancestor, err)
	}
}

// TestAKilledGitIsNotAFalseAnswer: a git that something else on the
// machine killed has said nothing about ancestry.
func TestAKilledGitIsNotAFalseAnswer(t *testing.T) {
	fx := repo(t)
	r := openAt(t, fx.dir)

	// The stand-in passes `-C <dir> merge-base …` on to sh, which reads
	// it as an option of its own and then a script to run: the
	// repository's path, now a script that kills its own shell.
	plantGit(t, map[string]standin.Answer{"merge-base": {PassOn: "/bin/sh"}})

	if err := os.RemoveAll(fx.dir); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(fx.dir, []byte("kill -KILL $$\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ancestor, err := r.IsAncestor(t.Context(), fx.root, "refs/heads/main")
	if ancestor || err == nil || !strings.Contains(err.Error(), "signal: killed") {
		t.Fatalf("IsAncestor = %v, %v, want the killed git as an error", ancestor, err)
	}
}

// TestAddNoteStoresStripspaced pins the storage semantics the
// read-back rule exists for: `git notes add` normalises the blob, so
// the stored bytes are NOT the written bytes — writing without a
// trailing newline still stores one, and the digest of what Note
// returns is the raw known answer, never the stripped one.
func TestAddNoteStoresStripspaced(t *testing.T) {
	t.Parallel()

	fx := repo(t)

	l := ledgerAt(t, fx.dir)

	if aerr := l.AddNote(t.Context(), fx.root, []byte(`{"the":"note"}`)); aerr != nil { // no trailing newline on purpose
		t.Fatalf("AddNote = %v", aerr)
	}

	stored, err := l.Note(t.Context(), fx.root)
	if err != nil {
		t.Fatalf("Note = %v", err)
	}

	if string(stored) != `{"the":"note"}`+"\n" {
		t.Fatalf("stored note = %q — git's stripspace contract changed", stored)
	}

	if got := fmt.Sprintf("%x", sha256.Sum256(stored)); got != noteRawSHA256 {
		t.Errorf("stored digest = %s, want the raw known answer %s", got, noteRawSHA256)
	}

	if aerr := l.AddNote(t.Context(), "not-a-revision", []byte("x")); aerr == nil {
		t.Error("AddNote accepted an implausible revision")
	}
}

// TestCloneMaterializesTheScratchTree pins the fix for the org-wide
// source-attest outage at the canon v1.41.0 cutover: --clone owns the
// whole scratch-tree lifecycle, so Clone must create the directory
// itself — every command here runs `git -C dir`, which chdirs before
// init could create anything, and the caller pre-creating the path is
// exactly the restated preparation --clone removed from the action.
func TestCloneMaterializesTheScratchTree(t *testing.T) {
	t.Parallel()

	fx := repo(t)
	remoteDir := t.TempDir()
	remote := gitCmd(t, remoteDir)
	remote("init", "-q", "--bare")

	local := gitCmd(t, fx.dir)
	local("remote", "add", "origin", remoteDir)
	local("push", "-q", "origin", "main")
	local("notes", "add", "-f", "-m", `{"seed":"note"}`, "HEAD")
	local("push", "-q", "origin", notesRef+":"+notesRef)

	// The scratch path does not exist — not even its parent.
	work := t.TempDir()
	scratch := filepath.Join(work, "work", "repo")

	if _, err := gitrepo.Clone(t.Context(), scratch, remoteDir, "",
		"source-attest", "source-attest@example.invalid",
		"refs/heads/main", notesRef); err != nil {
		t.Fatalf("Clone into a nonexistent path = %v", err)
	}

	git := gitCmd(t, scratch)
	for _, ref := range []string{"refs/heads/main", notesRef} {
		if got := git("rev-parse", "--verify", ref); got == "" {
			t.Errorf("Clone did not fetch %s", ref)
		}
	}

	// What the mode asked for comes to under this process's umask.
	const traversable = 0o750

	reference := filepath.Join(work, "reference")
	if err := os.Mkdir(reference, traversable); err != nil {
		t.Fatal(err)
	}

	if got, want := modeOf(t, scratch), modeOf(t, reference); got != want {
		t.Errorf("the scratch directory's mode = %v, want %v", got, want)
	}
}

// modeOf is the permissions of the file at path.
func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	return info.Mode().Perm()
}

// TestCloneNamesTheStepThatFailed: each command of a clone that fails
// ends it, and the refusal says which.
func TestCloneNamesTheStepThatFailed(t *testing.T) {
	remote := emitWorld(t)
	ledgerSpec := "+" + notesRef + ":" + notesRef

	for _, tt := range []struct{ name, arg, want string }{
		{"the init", "init", "gitrepo: init "},
		{"the committer's name", "user.name", "gitrepo: config user.name: "},
		{"the committer's email", "user.email", "gitrepo: config user.email: "},
		{"the ledger probe", "ls-remote", "gitrepo: probing " + notesRef + " on " + remote.url + ": "},
		{"the ledger fetch", ledgerSpec, "gitrepo: fetching " + notesRef + " from " + remote.url + ": "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			plantGit(t, map[string]standin.Answer{tt.arg: {Stderr: "fatal: no", Exit: 128}})

			r, err := gitrepo.Clone(t.Context(), filepath.Join(t.TempDir(), "repo"), remote.url, "",
				"n", "e@example.com", "refs/heads/main", notesRef)
			if r != nil || err == nil || !strings.HasPrefix(err.Error(), tt.want) {
				t.Fatalf("Clone = %v, %v, want %q", r, err, tt.want)
			}
		})
	}
}

// TestCloneWritesTheLedgerAsTheCommitterItWasGiven: the identity Clone
// is given is the one the ledger carries for good, whatever identity
// the environment exports (stele#675).
func TestCloneWritesTheLedgerAsTheCommitterItWasGiven(t *testing.T) {
	for _, role := range []string{"AUTHOR", "COMMITTER"} {
		t.Setenv("GIT_"+role+"_NAME", "somebody else")
		t.Setenv("GIT_"+role+"_EMAIL", "else@example.test")
	}

	fx := repo(t)
	scratch := filepath.Join(t.TempDir(), "repo")

	r, err := gitrepo.Clone(t.Context(), scratch, fx.dir, "",
		"source-attest", "attest@example.test", "refs/heads/main", notesRef)
	if err != nil {
		t.Fatalf("Clone = %v", err)
	}

	l, err := r.Ledger(notesRef)
	if err != nil {
		t.Fatalf("Ledger = %v", err)
	}

	if aerr := l.AddNote(t.Context(), fx.root, []byte(`{"a":"link"}`)); aerr != nil {
		t.Fatalf("AddNote = %v", aerr)
	}

	const want = "source-attest <attest@example.test> / source-attest <attest@example.test>"

	if got := gitCmd(t, scratch)("log", "-1", "--format=%an <%ae> / %cn <%ce>", notesRef); got != want {
		t.Errorf("the ledger commit's author / committer = %s, want %s", got, want)
	}
}

// TestCloneIgnoresAnInheritedObjectFormat: the scratch repository takes
// git's own default object format, never one the environment names,
// which would refuse every fetch from an ordinary repository
// (stele#675).
func TestCloneIgnoresAnInheritedObjectFormat(t *testing.T) {
	fx := repo(t)

	t.Setenv("GIT_DEFAULT_HASH", "sha256")

	r, err := gitrepo.Clone(t.Context(), filepath.Join(t.TempDir(), "repo"), fx.dir, "",
		"source-attest", "attest@example.test", "refs/heads/main", notesRef)
	if err != nil {
		t.Fatalf("Clone of a SHA-1 repository = %v", err)
	}

	if tip, terr := r.Tip(t.Context(), "refs/heads/main"); terr != nil || tip != fx.tip {
		t.Errorf("Tip = %q, %v, want %q", tip, terr, fx.tip)
	}
}

// TestCloneOfAnUnfoundedChain pins the genesis half of the fetch
// split: a remote WITHOUT the ledger ref is a repository whose chain
// has not been founded yet — data the engine judges, never a fetch
// failure. A strict fetch over both refs hard-fails here, which
// would make genesis-with---clone impossible on every fresh repo.
func TestCloneOfAnUnfoundedChain(t *testing.T) {
	t.Parallel()

	fx := repo(t)
	remoteDir := t.TempDir()
	remote := gitCmd(t, remoteDir)
	remote("init", "-q", "--bare")

	local := gitCmd(t, fx.dir)
	local("remote", "add", "origin", remoteDir)
	local("push", "-q", "origin", "main")
	// Deliberately NO notes push: the ledger does not exist yet.

	scratch := filepath.Join(t.TempDir(), "repo")

	r, err := gitrepo.Clone(t.Context(), scratch, remoteDir, "",
		"source-attest", "source-attest@example.invalid",
		"refs/heads/main", notesRef)
	if err != nil {
		t.Fatalf("Clone of an unfounded chain = %v, want the empty-ledger success", err)
	}

	notes, found, nerr := r.ChainNotes(t.Context(), notesRef)
	if nerr != nil || found || notes != nil {
		t.Fatalf("ChainNotes = %v, %v, %v — want the empty ledger", notes, found, nerr)
	}

	// The branch fetch stays strict: a branch the remote does not
	// have is an error in its own right, never an empty anything.
	if _, err := gitrepo.Clone(t.Context(), filepath.Join(t.TempDir(), "repo"), remoteDir, "",
		"source-attest", "source-attest@example.invalid",
		"refs/heads/absent", notesRef); err == nil {
		t.Fatal("Clone fetched a branch the remote does not have")
	}
}

// TestCloneRefusals: every argument guard, one row each — a clone
// that cannot say who it writes as or what it brings down is refused
// before anything touches the filesystem.
func TestCloneRefusals(t *testing.T) {
	t.Parallel()

	const anonymous = "gitrepo: a committer name and email are required — " +
		"every note this writes carries its author into a permanent ledger"

	for _, tc := range []struct {
		name, remote, committer, email, branch, notes, want string
	}{
		{"no remote", "", "n", "e", "refs/heads/main", "refs/notes/x", "a remote is required"},
		{"no committer", "r", "", "e", "refs/heads/main", "refs/notes/x", anonymous},
		{"no email", "r", "n", "", "refs/heads/main", "refs/notes/x", anonymous},
		{"unqualified branch", "r", "n", "e", "main", "refs/notes/x", "not fully qualified"},
		{"unqualified notes ref", "r", "n", "e", "refs/heads/main", "commits", "not fully qualified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := gitrepo.Clone(t.Context(), filepath.Join(t.TempDir(), "repo"),
				tc.remote, "", tc.committer, tc.email, tc.branch, tc.notes)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Clone = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestCloneRefusalsThatNeedARemote: the refusals above are answered
// before anything is created, so they never reach the scratch tree.
// These do, and each is a different failure the clone must not confuse
// with the one thing it is allowed to shrug at — a ledger the remote
// simply does not have yet.
func TestCloneRefusalsThatNeedARemote(t *testing.T) {
	t.Parallel()

	t.Run("a scratch path that cannot be created", func(t *testing.T) {
		t.Parallel()

		// A file where the scratch tree's parent belongs.
		blocked := filepath.Join(t.TempDir(), "occupied")
		if err := os.WriteFile(blocked, []byte("not a directory"), 0o600); err != nil {
			t.Fatal(err)
		}

		_, err := gitrepo.Clone(t.Context(), filepath.Join(blocked, "repo"),
			"file:///nowhere", "", "n", "e@x", "refs/heads/main", "refs/notes/commits")
		if err == nil || !strings.Contains(err.Error(), "scratch dir") {
			t.Fatalf("Clone = %v, want the scratch-dir refusal", err)
		}
	})

	t.Run("a remote that is not there", func(t *testing.T) {
		t.Parallel()

		_, err := gitrepo.Clone(t.Context(), filepath.Join(t.TempDir(), "repo"),
			"file://"+filepath.Join(t.TempDir(), "absent"), "", "n", "e@x",
			"refs/heads/main", "refs/notes/commits")
		if err == nil || !strings.Contains(err.Error(), "fetching refs/heads/main") {
			t.Fatalf("Clone = %v, want the branch fetch to refuse by name", err)
		}
	})

	t.Run("a branch the remote does not have", func(t *testing.T) {
		t.Parallel()

		// The branch fetch is strict on purpose: a branch that is not
		// there is an error in its own right, never an empty history.
		remote := t.TempDir()
		git := gitCmd(t, remote)
		git("init", "-q", "--bare")

		_, err := gitrepo.Clone(t.Context(), filepath.Join(t.TempDir(), "repo"),
			"file://"+remote, "", "n", "e@x", "refs/heads/absent", "refs/notes/commits")
		if err == nil || !strings.Contains(err.Error(), "fetching refs/heads/absent") {
			t.Fatalf("Clone = %v, want a refusal naming the branch", err)
		}
	})
}

func TestNotesPushAndFetch(t *testing.T) {
	t.Parallel()

	fx := repo(t)
	remoteDir := t.TempDir()
	git := gitCmd(t, remoteDir)
	git("init", "-q", "--bare")

	local := gitCmd(t, fx.dir)
	local("remote", "add", "origin", remoteDir)
	local("push", "-q", "origin", "main")

	l := ledgerAt(t, fx.dir)

	if err := l.PushNotes(t.Context(), "origin", ""); err != nil {
		t.Fatalf("PushNotes = %v", err)
	}

	// A second clone moves the remote notes ref; the stale first
	// clone's push must be REJECTED (the compare-and-swap), and after
	// a fetch it fast-forwards.
	otherDir := t.TempDir()
	other := gitCmd(t, otherDir)
	other("clone", "-q", "-b", "main", remoteDir, ".")
	other("fetch", "-q", "origin", "+"+notesRef+":"+notesRef)
	other("notes", "add", "-f", "-m", `{"other":"note"}`, "HEAD~1")
	other("push", "-q", "origin", notesRef+":"+notesRef)

	if err := l.AddNote(t.Context(), fx.tip, []byte(`{"mine":"note"}`)); err != nil {
		t.Fatalf("AddNote = %v", err)
	}

	if err := l.PushNotes(t.Context(), "origin", ""); err == nil {
		t.Fatal("PushNotes fast-forwarded over a moved remote — the compare-and-swap is gone")
	}

	if err := l.FetchNotes(t.Context(), "origin", ""); err != nil {
		t.Fatalf("FetchNotes = %v", err)
	}

	if err := l.AddNote(t.Context(), fx.tip, []byte(`{"mine":"note"}`)); err != nil {
		t.Fatalf("AddNote after fetch = %v", err)
	}

	if err := l.PushNotes(t.Context(), "origin", ""); err != nil {
		t.Fatalf("PushNotes after fetch = %v", err)
	}
}

// ledgerAt is one repository's ledger on the test notes ref.
func ledgerAt(t *testing.T, dir string) *gitrepo.Ledger {
	t.Helper()

	l, err := openAt(t, dir).Ledger(notesRef)
	if err != nil {
		t.Fatalf("Ledger = %v", err)
	}

	return l
}

// gitCmd is the fixture runner rebound to any directory.
func gitCmd(t *testing.T, dir string) func(args ...string) string {
	t.Helper()

	return func(args ...string) string {
		t.Helper()

		cmd := exec.CommandContext(t.Context(), "git",
			append([]string{"-C", dir}, args...)...)
		cmd.Env = gitrepo.Env(
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
		)

		var out bytes.Buffer

		cmd.Stdout = &out
		cmd.Stderr = &out

		if err := cmd.Run(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out.String())
		}

		return strings.TrimSpace(out.String())
	}
}

// TestPreflightProofs pins the two engine preflight primitives: the
// committer identity probe, and the push proof — which must actually
// prove something (a throwaway note advances the ref so the dry-run
// exercises auth and fast-forward), never move the remote, and
// restore the local ref exactly.
func TestPreflightProofs(t *testing.T) {
	t.Parallel()

	fx := repo(t)
	remoteDir := t.TempDir()
	remote := gitCmd(t, remoteDir)
	remote("init", "-q", "--bare")

	local := gitCmd(t, fx.dir)
	local("remote", "add", "origin", remoteDir)
	local("push", "-q", "origin", "main")

	r, err := gitrepo.Open(t.Context(), fx.dir)
	if err != nil {
		t.Fatalf("Open = %v", err)
	}

	l := ledgerAt(t, fx.dir)

	if cerr := r.CommitterIdent(t.Context()); cerr != nil {
		t.Fatalf("CommitterIdent = %v", cerr)
	}

	if aerr := l.AddNote(t.Context(), fx.root, []byte(`{"seed":"note"}`)); aerr != nil {
		t.Fatalf("AddNote = %v", aerr)
	}

	if perr := l.PushNotes(t.Context(), "origin", ""); perr != nil {
		t.Fatalf("PushNotes = %v", perr)
	}

	before := local("rev-parse", notesRef)

	if derr := l.DryRunPushNotes(t.Context(), "origin", "", fx.tip); derr != nil {
		t.Fatalf("DryRunPushNotes = %v", derr)
	}

	if after := local("rev-parse", notesRef); after != before {
		t.Fatalf("the push proof left the local ref moved: %s → %s", before, after)
	}

	remoteRef := remote("rev-parse", notesRef)
	if remoteRef != before {
		t.Fatalf("the push proof moved the REMOTE: %s, want %s", remoteRef, before)
	}

	// A remote that moved underneath the run rejects the proof — the
	// same compare-and-swap posture as the real push.
	otherDir := t.TempDir()
	other := gitCmd(t, otherDir)
	other("clone", "-q", "-b", "main", remoteDir, ".")
	other("fetch", "-q", "origin", "+"+notesRef+":"+notesRef)
	other("notes", "add", "-f", "-m", `{"other":"note"}`, "HEAD~1")
	other("push", "-q", "origin", notesRef+":"+notesRef)

	if derr := l.DryRunPushNotes(t.Context(), "origin", "", fx.tip); derr == nil {
		t.Fatal("the push proof fast-forwarded over a moved remote")
	}
}

// TestEnvScrubsEveryLocalEnvVar pins the hook-safety guarantee
// against git's OWN list: every variable the installed git names as
// repository-local (`git rev-parse --local-env-vars`), GIT_NAMESPACE,
// and a GIT_CONFIG_COUNT pair are set, and Env must carry none of
// them. A git hook exports GIT_DIR, and the belt's pre-push runs this
// suite — an inherited locator silently redirects every fixture
// command into the REAL repository (observed live: fixture commits
// landing on a work branch during push, stele#101's PR); an inherited
// config variable carries configuration past the /dev/null pins
// (stele#426). A git release that names one of Env's exceptions
// repository-local reds this.
func TestEnvScrubsEveryLocalEnvVar(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "git", "rev-parse", "--local-env-vars").Output()
	if err != nil {
		t.Fatalf("git rev-parse --local-env-vars: %v", err)
	}

	names := append(strings.Fields(string(out)), "GIT_NAMESPACE", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0")
	if len(names) < 15 {
		t.Fatalf("git names only %d local variable(s): %v", len(names), names)
	}

	for _, name := range names {
		t.Setenv(name, "/decoy")
	}

	for _, kv := range gitrepo.Env() {
		name, _, _ := strings.Cut(kv, "=")
		if slices.Contains(names, name) {
			t.Errorf("Env() carries %s — an inherited repository-local variable reaches every spawned git", kv)
		}
	}
}

// TestEnvPassesOnlyWhatReachesARemote: of git's own variables a child
// git inherits the ones that say how to reach a remote and no other,
// and everything that is not git's passes (stele#675).
func TestEnvPassesOnlyWhatReachesARemote(t *testing.T) {
	for _, tt := range []struct {
		name   string
		passes bool
	}{
		{"GIT_ALLOW_PROTOCOL", true},
		{"GIT_ASKPASS", true},
		{"GIT_EXEC_PATH", true},
		{"GIT_SSH", true},
		{"GIT_TERMINAL_PROMPT", true},
		{"GIT_HTTP_USER_AGENT", true},
		{"GIT_PROXY_COMMAND", true},
		{"GIT_SSH_COMMAND", true},
		{"GIT_SSH_VARIANT", true},
		{"GIT_SSL_CAINFO", true},
		{"SSH_AUTH_SOCK", true},
		{"HTTPS_PROXY", true},
		{"NOT_GIT_TRACE", true},
		{"GIT_AUTHOR_NAME", false},
		{"GIT_COMMITTER_NAME", false},
		{"GIT_CURL_VERBOSE", false},
		{"GIT_DEFAULT_HASH", false},
		{"GIT_TRACE", false},
		// Named like an exception, and not one.
		{"GIT_ASKPASS_LATER", false},
		{"GIT_SSHD", false},
		{"GIT_A_VARIABLE_NO_RELEASE_HAS_YET", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(tt.name, "inherited")

			if got := slices.Contains(gitrepo.Env(), tt.name+"=inherited"); got != tt.passes {
				t.Errorf("Env() carries the inherited %s = %v, want %v", tt.name, got, tt.passes)
			}
		})
	}
}

// TestEnvExtrasAndPins proves the config pins survive and extras
// append after them, so a caller's override wins — including a
// GIT_CONFIG_COUNT of the caller's own over an inherited one the
// scrub removed (auth.go's credential header rides exactly so).
func TestEnvExtrasAndPins(t *testing.T) {
	t.Setenv("GIT_CONFIG_COUNT", "7")

	for _, tt := range []struct {
		name  string
		extra []string
		want  []string
		gone  []string
	}{
		{
			name:  "pins and an extra",
			extra: []string{"GIT_AUTHOR_NAME=t"},
			want:  []string{"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_AUTHOR_NAME=t"},
			gone:  []string{"GIT_CONFIG_COUNT=7"},
		},
		{
			name:  "an extra GIT_CONFIG_COUNT survives",
			extra: []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=x"},
			want:  []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=x"},
			gone:  []string{"GIT_CONFIG_COUNT=7"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			env := gitrepo.Env(tt.extra...)

			for _, want := range tt.want {
				if !slices.Contains(env, want) {
					t.Errorf("Env() lacks %s", want)
				}
			}

			for _, gone := range tt.gone {
				if slices.Contains(env, gone) {
					t.Errorf("Env() still carries the inherited %s", gone)
				}
			}
		})
	}
}

// TestEnvHookedGitStaysInDir is the behavioural half: with a hook's
// environment inherited — GIT_DIR pointing at a decoy repository, or
// a GIT_CONFIG_COUNT pair declaring the repository bare — a fixture
// git still operates on the -C work tree and the decoy stays empty.
func TestEnvHookedGitStaysInDir(t *testing.T) {
	for _, tt := range []struct {
		name string
		env  func(decoy string) map[string]string
	}{
		{
			name: "an inherited GIT_DIR",
			env: func(decoy string) map[string]string {
				return map[string]string{"GIT_DIR": filepath.Join(decoy, ".git")}
			},
		},
		{
			// The row stele#426 names. Measured on git 2.50.1: repository
			// discovery reads core.bare from the repository's own config
			// only, so this row holds even without the scrub — the row
			// below is the one that reds when inherited config leaks.
			name: "an inherited config pair making the repository bare",
			env: func(string) map[string]string {
				return map[string]string{
					"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.bare", "GIT_CONFIG_VALUE_0": "true",
				}
			},
		},
		{
			name: "an inherited config pair changing what a read reports",
			env: func(string) map[string]string {
				return map[string]string{
					"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.abbrev", "GIT_CONFIG_VALUE_0": "40",
				}
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			decoy := t.TempDir()
			fx := repo(t)

			for k, v := range tt.env(decoy) {
				t.Setenv(k, v)
			}

			git := gitCmd(t, fx.dir)
			git("commit", "-q", "--allow-empty", "-m", "chore: stay home")

			tip := strings.TrimSpace(git("rev-parse", "HEAD"))
			if strings.TrimSpace(git("log", "-1", "--format=%s")) != "chore: stay home" || tip == fx.tip {
				t.Fatal("the commit did not land in the -C repository")
			}

			if bare := strings.TrimSpace(git("rev-parse", "--is-bare-repository")); bare != "false" {
				t.Fatalf("the -C work tree reads as bare=%s — inherited configuration reached the child git", bare)
			}

			if short := strings.TrimSpace(git("rev-parse", "--short", "HEAD")); len(short) == len(tip) {
				t.Fatalf("--short answered the full %s — inherited configuration reached the child git", short)
			}

			if _, err := os.Stat(filepath.Join(decoy, ".git")); err == nil {
				t.Fatal("the decoy GIT_DIR was written — the hook's repository would have been vandalised")
			}
		})
	}
}
