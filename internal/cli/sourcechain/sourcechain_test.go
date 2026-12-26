package sourcechain_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/testing/data"

	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/trust"
)

// notesRef is the ledger of the histories below.
const notesRef = "refs/notes/commits"

// open opens a repository the test built.
func open(t *testing.T, r *gittest.Repo) sourcechain.Clone {
	t.Helper()

	c, err := sourcechain.Open(t.Context(), r.Dir)
	if err != nil {
		t.Fatal(err)
	}

	return c
}

// TestOpenRefusesWhatIsNoClone: a directory that is not there is no
// repository to read.
func TestOpenRefusesWhatIsNoClone(t *testing.T) {
	t.Parallel()

	c, err := sourcechain.Open(t.Context(), filepath.Join(t.TempDir(), "gone"))
	if err == nil || c.Repo != nil {
		t.Errorf("Open = %+v, %v, want a refusal and no clone", c, err)
	}
}

// TestCloneReadsTheLedgerNamed: a history starts where it is asked
// to, and its notes are the protected branch's.
func TestCloneReadsTheLedgerNamed(t *testing.T) {
	t.Parallel()

	r := gittest.New(t)
	first := r.Commit("one")
	r.Commit("two")
	r.Note(notesRef, first, []byte("main's"))
	r.Note("refs/notes/other", first, []byte("another's"))

	name, ledger := "main", notesRef

	h, err := open(t, r).HistoryAt(t.Context(), &policy.ProtectedBranch{Name: &name, NotesRef: &ledger}, first)
	if err != nil {
		t.Fatal(err)
	}

	if note := strings.TrimSpace(string(h.Note(first))); h.Start() != first || note != "main's" {
		t.Errorf("the history starts at %s and notes %q, want %s and main's", h.Start(), note, first)
	}
}

// TestFindTag: the commit a tag points at, with its object where it has
// one, and a tag that was not fetched is said to be missing.
func TestFindTag(t *testing.T) {
	t.Parallel()

	r := gittest.New(t)
	first, second := r.Commit("one"), r.Commit("two")
	r.Lightweight("v1.0.0", first)
	r.Annotated("v1.0.1", second, "minter", true)

	c := open(t, r)

	if commit, obj, err := sourcechain.FindTag(t.Context(), c, "v1.0.0"); err != nil || commit != first || obj != nil {
		t.Errorf("a lightweight tag = %s, %+v, %v, want %s and no object", commit, obj, err, first)
	}

	commit, obj, err := sourcechain.FindTag(t.Context(), c, "v1.0.1")
	if err != nil || commit != second || obj == nil || obj.Tagger != "minter" {
		t.Errorf("an annotated tag = %s, %+v, %v, want %s and its object", commit, obj, err, second)
	}

	const want = "source verdict: tag v1.0 is not in the clone — fetch it"
	if commit, obj, err := sourcechain.FindTag(t.Context(), c, "v1.0"); commit != "" || obj != nil || err == nil ||
		err.Error() != want {
		t.Errorf("an absent tag = %q, %+v, %v, want %q", commit, obj, err, want)
	}
}

// tornTags is a clone whose tags cannot be listed, or listed and not
// resolved.
type tornTags struct{ listing, resolving error }

func (g tornTags) TagRefs(context.Context) ([]gitrepo.TagRef, error) {
	return []gitrepo.TagRef{{Name: "v1.0.0"}}, g.listing
}

func (g tornTags) ResolveTag(context.Context, gitrepo.TagRef) (string, *gitrepo.TagObject, error) {
	return "half read", &gitrepo.TagObject{}, g.resolving
}

// TestFindTagSaysWhatItCouldNotRead: neither refusal answers with a
// commit.
func TestFindTagSaysWhatItCouldNotRead(t *testing.T) {
	t.Parallel()

	torn := errors.New("torn")

	for name, g := range map[string]tornTags{"the listing": {listing: torn}, "the tag": {resolving: torn}} {
		commit, obj, err := sourcechain.FindTag(t.Context(), g, "v1.0.0")
		if commit != "" || obj != nil || !errors.Is(err, torn) || err.Error() != "source verdict: torn" {
			t.Errorf("%s: FindTag = %q, %+v, %v, want the refusal alone", name, commit, obj, err)
		}
	}
}

// TestTagIdentity: the signer the tags policy declares, or a pattern that
// is none.
func TestTagIdentity(t *testing.T) {
	t.Parallel()

	id, err := sourcechain.TagIdentity("^https://github\\.com/acme/", "https://token.example.com")
	if err != nil || id.SANPattern.String() != "^https://github\\.com/acme/" || id.Issuer != "https://token.example.com" {
		t.Errorf("TagIdentity = %+v, %v", id, err)
	}

	id, err = sourcechain.TagIdentity("(", "https://token.example.com")
	if id != (trust.TagIdentity{}) || err == nil || !strings.HasPrefix(err.Error(), "identity pattern: ") {
		t.Errorf("TagIdentity = %+v, %v, want the pattern refused", id, err)
	}
}

// TestVerifyTagSignatureIsTheTrustedRoots: the shipped check is built
// from the root it is handed: one that is no root refuses as such, and a
// real one refuses a signature that is none.
func TestVerifyTagSignatureIsTheTrustedRoots(t *testing.T) {
	t.Parallel()

	id, err := sourcechain.TagIdentity("^https://github\\.com/acme/", "https://token.example.com")
	if err != nil {
		t.Fatal(err)
	}

	root, err := data.TrustedRoot(t, "public-good.json").MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}

	for name, tt := range map[string]struct {
		root []byte
		want string
	}{
		"no root":      {[]byte("junk"), "trusted root: "},
		"no signature": {root, "trust: "},
	} {
		verdict, err := sourcechain.VerifyTagSignature(
			t.Context(), tt.root, []byte("a tag"), []byte("no signature"), id, trust.TagFloorObserverTimestamp,
		)
		if verdict != nil || err == nil || !strings.HasPrefix(err.Error(), tt.want) {
			t.Errorf("%s: VerifyTagSignature = %v, %v, want a refusal starting %q", name, verdict, err, tt.want)
		}
	}
}
