package sourcechain_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/testing/data"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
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

// TestReadVerdict: a published verdict is held against the tag's commit
// and the link the ledger holds on it, and every read of one history
// costs one walk of its chain.
func TestReadVerdict(t *testing.T) {
	t.Parallel()

	r := clitest.NewSourceRepo(t)
	commit := r.Commit("one")
	r.Link(clitest.Policy, commit)

	tags := []string{"v1.0.0", "v1.0.1"}
	envelopes := map[string][]byte{}

	for _, tag := range tags {
		r.Annotated(tag, commit, "minter", true)
		envelopes[tag] = r.SourceVerdict(clitest.Policy, tag)
	}

	doc, err := policyfile.Load([]byte(clitest.Policy))
	if err != nil {
		t.Fatal(err)
	}

	p, pins := doc.Verify(), verify.Pins{Machinery: clitest.MachineryPin}
	at := verify.Coords{Owner: "acme", Repo: "widget"}

	var said []string

	h := sourcechain.NewHistory(p, at.Repository(), open(t, r.Repo), r.BV, func(format string, args ...any) {
		said = append(said, fmt.Sprintf(format, args...))
	})
	if len(said) != 0 {
		t.Errorf("binding the history said %q, want nothing walked yet", said)
	}

	for _, tag := range tags {
		at.Tag = tag

		got, err := sourcechain.ReadVerdict(t.Context(), p, at, pins, h, envelopes[tag], r.BV)
		if err != nil || got.Commit() != commit {
			t.Errorf("ReadVerdict of %s = %+v, %v, want %s", tag, got, err, commit)
		}
	}

	if want := []string{
		"verify: link at " + commit[:12] + " verified",
		"verify: chain acme/widget: 1 link(s) verified, ledger walk 1/1",
	}; !slices.Equal(said, want) {
		t.Errorf("two reads said %q, want one walk: %q", said, want)
	}

	at.Tag = "v2.0.0"

	const absent = "verify: source verdict: tag v2.0.0 is not in the clone — fetch it"
	if got, err := sourcechain.ReadVerdict(t.Context(), p, at, pins, h, envelopes["v1.0.0"], r.BV); got != nil ||
		err == nil || err.Error() != absent {
		t.Errorf("ReadVerdict = %+v, %v, want %q", got, err, absent)
	}
}
