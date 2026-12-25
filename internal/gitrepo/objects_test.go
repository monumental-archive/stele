package gitrepo_test

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/standin"
)

// tagWorld is a repository carrying every shape a tag walk reads: a
// signed and an unsigned annotated tag, a lightweight one, a merge, and
// a ledger holding a link and a scaffolding note.
type tagWorld struct {
	repo                   *gittest.Repo
	root, side, merge, tip string
	signedRaw              []byte
	signedSHA, unsignedSHA string
	jsonNote, scaffoldNote []byte
}

func newTagWorld(t *testing.T) tagWorld {
	t.Helper()

	r := gittest.New(t)
	w := tagWorld{repo: r}

	w.root = r.Commit("feat: the first commit\n\nwith a body")
	r.Git("checkout", "-q", "-b", "side")
	w.side = r.Commit("fix: on the side")
	r.Git("checkout", "-q", "main")
	r.Commit("chore: on main")
	r.Git("merge", "-q", "--no-ff", "-m", "merge the side", "side")
	w.merge = r.Git("rev-parse", "HEAD")
	w.tip = r.Commit("docs: the tip")

	signed := r.Annotated("v1.0.0", w.merge, "tag-mint[bot]", true)
	w.signedRaw, w.signedSHA = signed.Raw, signed.SHA
	w.unsignedSHA = r.Annotated("v0.9.0", w.root, "someone", false).SHA
	r.Lightweight("v0.1.0", w.root)

	w.jsonNote = []byte(`{"version": 3, "provenance": {"bundle": {}}}`)
	w.scaffoldNote = []byte("scaffolding, not a link\n")
	r.Note(notesRef, w.tip, w.jsonNote)
	r.Note(notesRef, w.root, w.scaffoldNote)

	return w
}

func openAt(t *testing.T, dir string) *gitrepo.Repo {
	t.Helper()

	r, err := gitrepo.Open(t.Context(), dir)
	if err != nil {
		t.Fatalf("Open = %v", err)
	}

	return r
}

func TestTagRefsListsEveryTagWithItsKind(t *testing.T) {
	t.Parallel()

	w := newTagWorld(t)

	got, err := openAt(t, w.repo.Dir).TagRefs(t.Context())
	if err != nil {
		t.Fatalf("TagRefs = %v", err)
	}

	want := []gitrepo.TagRef{
		{Name: "v0.1.0", ObjectSHA: w.root, Annotated: false},
		{Name: "v0.9.0", ObjectSHA: w.unsignedSHA, Annotated: true},
		{Name: "v1.0.0", ObjectSHA: w.signedSHA, Annotated: true},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("TagRefs =\n%+v\nwant\n%+v", got, want)
	}
}

func TestTagRefsOfAnUntaggedRepositoryIsEmpty(t *testing.T) {
	t.Parallel()

	r := gittest.New(t)
	r.Commit("feat: one")

	got, err := openAt(t, r.Dir).TagRefs(t.Context())
	if err != nil || len(got) != 0 {
		t.Fatalf("TagRefs = %v, %v — no tags is an answer", got, err)
	}
}

// TestTagObjectSplitsTheSignatureAsGitDoes: the payload is every byte
// before the signature block and the block is the rest, so the two
// rejoin into the stored object exactly.
func TestTagObjectSplitsTheSignatureAsGitDoes(t *testing.T) {
	t.Parallel()

	w := newTagWorld(t)
	r := openAt(t, w.repo.Dir)

	signed, err := r.TagObject(t.Context(), w.signedSHA)
	if err != nil {
		t.Fatalf("TagObject = %v", err)
	}

	if signed.Tagger != "tag-mint[bot]" || signed.Target != w.merge {
		t.Fatalf("TagObject = %+v, want the mint's tag on the merge", signed)
	}

	if string(signed.Signature) != gittest.Signature {
		t.Fatalf("Signature = %q, want the block alone", signed.Signature)
	}

	if !bytes.Equal(append(slices.Clone(signed.Payload), signed.Signature...), w.signedRaw) {
		t.Fatalf("payload + signature does not rejoin into the stored object:\n%q", signed.Payload)
	}

	unsigned, err := r.TagObject(t.Context(), w.unsignedSHA)
	if err != nil {
		t.Fatalf("TagObject = %v", err)
	}

	if unsigned.Payload != nil || unsigned.Signature != nil || unsigned.Target != w.root {
		t.Fatalf("unsigned = %+v, want no signature material and the root as target", unsigned)
	}
}

func TestTagObjectRefusals(t *testing.T) {
	t.Parallel()

	w := newTagWorld(t)
	r := openAt(t, w.repo.Dir)

	for _, tc := range []struct{ name, sha, says string }{
		{name: "an abbreviated id", sha: w.signedSHA[:12], says: "is not a full object id"},
		{name: "an object that is not a tag", sha: w.root, says: "gitrepo: tag object " + w.root + ": git cat-file"},
		{
			name: "an absent object", sha: strings.Repeat("0", 40),
			says: "gitrepo: tag object " + strings.Repeat("0", 40) + ": git cat-file",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := r.TagObject(t.Context(), tc.sha); err == nil || !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("TagObject(%s) = %v, want it to say %q", tc.sha, err, tc.says)
			}
		})
	}
}

// TestResolveTagIsTheOneResolution: both kinds of tag resolve to their
// target through one function, and TagCommit asks the same one.
func TestResolveTagIsTheOneResolution(t *testing.T) {
	t.Parallel()

	w := newTagWorld(t)
	r := openAt(t, w.repo.Dir)

	refs, err := r.TagRefs(t.Context())
	if err != nil {
		t.Fatalf("TagRefs = %v", err)
	}

	want := map[string]string{"v0.1.0": w.root, "v0.9.0": w.root, "v1.0.0": w.merge}

	for _, ref := range refs {
		target, obj, rerr := r.ResolveTag(t.Context(), ref)
		if rerr != nil || target != want[ref.Name] || (obj == nil) == ref.Annotated {
			t.Fatalf("ResolveTag(%s) = %s, %+v, %v", ref.Name, target, obj, rerr)
		}

		commit, cerr := r.TagCommit(t.Context(), ref.Name)
		if cerr != nil || commit != target {
			t.Fatalf("TagCommit(%s) = %s, %v, want %s", ref.Name, commit, cerr, target)
		}
	}

	// One name sorts between the tags there are, one after them all.
	for _, absent := range []string{"v0.5.0", "v9.9.9"} {
		got, err := r.TagCommit(t.Context(), absent)
		if err == nil || !strings.Contains(err.Error(), "no tag "+absent) || got != "" {
			t.Fatalf("TagCommit(%s) = %q, %v, want the absence named", absent, got, err)
		}
	}

	broken := gitrepo.TagRef{Name: "v0.0.1", ObjectSHA: w.root, Annotated: true}
	if target, obj, err := r.ResolveTag(t.Context(), broken); err == nil || target != "" || obj != nil {
		t.Fatalf("ResolveTag = %q, %+v, %v: it read a commit as a tag object", target, obj, err)
	}
}

// TestTagsOfAVanishedRepository: tags git could not list are an error,
// never a repository with no tags.
func TestTagsOfAVanishedRepository(t *testing.T) {
	t.Parallel()

	g := gittest.New(t)
	g.Commit("feat: one")
	r := openAt(t, g.Dir)

	if err := os.RemoveAll(g.Dir); err != nil {
		t.Fatal(err)
	}

	const want = "gitrepo: listing tags: "

	if refs, err := r.TagRefs(t.Context()); err == nil || !strings.HasPrefix(err.Error(), want) || refs != nil {
		t.Errorf("TagRefs = %v, %v, want an error starting %q", refs, err, want)
	}

	if got, err := r.TagCommit(t.Context(), "v1.0.0"); err == nil || !strings.HasPrefix(err.Error(), want) || got != "" {
		t.Errorf("TagCommit = %q, %v, want an error starting %q", got, err, want)
	}
}

// TestChainNotesReadsTheLedgerWhole: every note with the revision it
// annotates, bytes exactly as stored — scaffolding included, since
// deciding what is a link is the consumer's.
func TestChainNotesReadsTheLedgerWhole(t *testing.T) {
	t.Parallel()

	w := newTagWorld(t)
	r := openAt(t, w.repo.Dir)

	got, found, err := r.ChainNotes(t.Context(), notesRef)
	if err != nil || !found {
		t.Fatalf("ChainNotes = found %v, %v", found, err)
	}

	byRev := map[string][]byte{}
	for _, n := range got {
		byRev[n.Rev] = n.Note
	}

	if len(got) != 2 || len(byRev) != 2 {
		t.Fatalf("ChainNotes = %d notes, want 2", len(got))
	}

	// The same bytes Note reads one at a time — one reading, two doors.
	l := ledgerAt(t, w.repo.Dir)

	for rev, note := range byRev {
		one, nerr := l.Note(t.Context(), rev)
		if nerr != nil || !bytes.Equal(one, note) {
			t.Fatalf("Note(%s) = %q, %v; ChainNotes said %q", rev, one, nerr, note)
		}
	}

	if !bytes.HasPrefix(byRev[w.tip], w.jsonNote) || !bytes.HasPrefix(byRev[w.root], w.scaffoldNote) {
		t.Fatalf("ChainNotes = %q", byRev)
	}
}

// TestChainNotesOfAMissingRef: a notes ref that does not exist is an
// answer — not found, no notes, no error.
func TestChainNotesOfAMissingRef(t *testing.T) {
	t.Parallel()

	r := gittest.New(t)
	r.Commit("feat: one")

	got, found, err := openAt(t, r.Dir).ChainNotes(t.Context(), notesRef)
	if err != nil || found || got != nil {
		t.Fatalf("ChainNotes = %v, %v, %v — an absent notes ref is an empty chain", got, found, err)
	}
}

// TestChainNotesOfAnEmptiedLedger: a ledger whose last note was removed
// is still there, and holds nothing.
func TestChainNotesOfAnEmptiedLedger(t *testing.T) {
	t.Parallel()

	g := gittest.New(t)
	tip := g.Commit("feat: one")
	g.Note(notesRef, tip, []byte("a note"))
	g.Git("notes", "--ref", notesRef, "remove", tip)

	got, found, err := openAt(t, g.Dir).ChainNotes(t.Context(), notesRef)
	if err != nil || !found || len(got) != 0 {
		t.Fatalf("ChainNotes = %v, %v, %v, want a ledger with no notes", got, found, err)
	}
}

// refuseChainNotes requires a read of the ledger to fail with this
// message's start, and to answer nothing beside the error.
func refuseChainNotes(t *testing.T, dir, want string) {
	t.Helper()

	got, found, err := openAt(t, dir).ChainNotes(t.Context(), notesRef)
	if err == nil || !strings.HasPrefix(err.Error(), want) || found || got != nil {
		t.Fatalf("ChainNotes = %v, %v, %v, want an error starting %q", got, found, err, want)
	}
}

// TestChainNotesRefusesPartOfALedger: a ledger that is there and cannot
// be read whole answers nothing, whichever read failed.
func TestChainNotesRefusesPartOfALedger(t *testing.T) {
	t.Parallel()

	t.Run("a notes ref that is not one", func(t *testing.T) {
		t.Parallel()

		fx := repo(t)
		git := gitCmd(t, fx.dir)
		git("update-ref", notesRef, git("notes", "list", fx.tip))
		refuseChainNotes(t, fx.dir, "gitrepo: notes list: ")
	})

	t.Run("ids that are not 40 hex", func(t *testing.T) {
		t.Parallel()

		refuseChainNotes(t, sha256Repo(t).dir, "gitrepo: notes list line ")
	})
}

// TestChainNotesRefusesAFailedBatch: a cat-file that fails is an error,
// never a ledger of empty notes. Not parallel: PATH is the process's.
func TestChainNotesRefusesAFailedBatch(t *testing.T) {
	fx := repo(t)

	plantGit(t, map[string]standin.Answer{"cat-file": {Exit: 1}})
	refuseChainNotes(t, fx.dir, "gitrepo: reading note blobs: ")
}

// brokenLedgers are the files that, holding garbage, leave the notes
// ref there and unreadable.
var brokenLedgers = map[string]string{
	"garbage in the ref's file": notesRef,
	"a corrupt packed-refs":     "packed-refs",
}

// breakLedger writes garbage over one of a repository's ref files. The
// refs are packed first, so looking one up has to read packed-refs.
func breakLedger(t *testing.T, g *gittest.Repo, file string) {
	t.Helper()

	g.Git("pack-refs", "--all")

	broken := filepath.Join(g.Dir, ".git", file)
	if err := os.MkdirAll(filepath.Dir(broken), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(broken, []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestChainNotesOfABrokenRef: a ledger git cannot look up is an error
// naming the ref, never an absent one.
func TestChainNotesOfABrokenRef(t *testing.T) {
	t.Parallel()

	for name, file := range brokenLedgers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			w := newTagWorld(t)
			r := openAt(t, w.repo.Dir)
			breakLedger(t, w.repo, file)

			got, found, err := r.ChainNotes(t.Context(), notesRef)
			if err == nil || !strings.HasPrefix(err.Error(), "gitrepo: looking up "+notesRef+": ") || found || got != nil {
				t.Fatalf("ChainNotes = %v, %v, %v, want an error naming %s", got, found, err, notesRef)
			}
		})
	}
}
