// What one release's readers are handed (stele#574, stele#579). The
// contract sources, the walk's legs, subject derivation and pin
// resolution ask some of the same questions of one release. None of
// them holds a forge: each is handed the release, and the release asks
// the forge once for each thing, on first need.

package assert

import (
	"context"
	"fmt"
	"strings"

	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/verify"
)

// answers remembers the first answer to each question, a value or a
// refusal, so that every reader is given the same one. It takes no
// lock, and every reader is handed the same value, which none may
// change.
type answers[Q comparable, A any] map[Q]answer[A]

type answer[A any] struct {
	value A
	err   error
}

// ask gives the remembered answer, reading it on first asking.
func (m answers[Q, A]) ask(q Q, read func() (A, error)) answer[A] {
	a, asked := m[q]
	if !asked {
		a.value, a.err = read()
		m[q] = a
	}

	return a
}

// ReleaseView is one release as its readers see it, built before the
// release's contract is resolved and dropped when the release is done,
// so a run holds one release's evidence at a time.
type ReleaseView struct {
	at      verify.Coords
	forge   gh.Forge
	commits *CommitFiles

	// store is the attestation store, for the presence check and both
	// halves of the engine.
	store *verify.StoreView

	assets  answers[verify.Coords, []string]
	content answers[string, []byte]
	files   answers[string, fileRead]
	pins    answers[*PinRoots, verify.Pins]
}

// NewReleaseView prepares the view of one release, reading nothing.
// commits is the run's: what it remembers outlives this release.
func NewReleaseView(forge gh.Forge, commits *CommitFiles, owner, repo, tag string) *ReleaseView {
	return &ReleaseView{
		at:      verify.Coords{Owner: owner, Repo: repo, Tag: tag},
		forge:   forge,
		commits: commits,
		store:   verify.NewStoreView(forgeStore{forge: forge}),
		assets:  answers[verify.Coords, []string]{},
		content: answers[string, []byte]{},
		files:   answers[string, fileRead]{},
		pins:    answers[*PinRoots, verify.Pins]{},
	}
}

// Assets lists the names of the release's assets.
func (r *ReleaseView) Assets(ctx context.Context) ([]string, error) {
	a := r.assets.ask(r.at, func() ([]string, error) {
		return r.forge.ReleaseAssets(ctx, r.at.Owner, r.at.Repo, r.at.Tag)
	})

	return a.value, a.err
}

// Asset is one release asset's bytes.
func (r *ReleaseView) Asset(ctx context.Context, name string) ([]byte, error) {
	a := r.content.ask(name, func() ([]byte, error) {
		return r.forge.Asset(ctx, r.at.Owner, r.at.Repo, r.at.Tag, name)
	})

	return a.value, a.err
}

// FileAtTag is a file of the release's repository at its tag;
// found=false is the forge's 404 — an answer.
//
//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (r *ReleaseView) FileAtTag(ctx context.Context, path string) ([]byte, bool, error) {
	a := r.files.ask(path, func() (fileRead, error) {
		return asRead(r.forge.FileAt(ctx, r.at.Owner, r.at.Repo, path, r.at.Tag))
	})

	return a.value.content, a.value.found, a.err
}

// FileAtCommit is a file of any repository at a full commit id, through
// the run's view of them.
//
//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (r *ReleaseView) FileAtCommit(ctx context.Context, owner, repo, path, sha string) ([]byte, bool, error) {
	return r.commits.FileAt(ctx, owner, repo, path, sha)
}

// String names the release in full.
func (r *ReleaseView) String() string { return r.at.Slug() + "@" + r.at.Tag }

// signingPins are the pins the roots resolve this release to, for the
// release check and the source verdict.
func (r *ReleaseView) signingPins(ctx context.Context, roots *PinRoots) (verify.Pins, error) {
	a := r.pins.ask(roots, func() (verify.Pins, error) { return roots.Resolve(ctx, r) })

	return a.value, a.err
}

// subject names the release as the walk's findings do.
func (r *ReleaseView) subject() string { return r.at.Repo + "@" + r.at.Tag }

// FileReader is the one forge read the commit-file view makes: a file
// at a ref. found=false is the forge's 404 — an answer.
type FileReader interface {
	FileAt(ctx context.Context, owner, repo, path, ref string) (content []byte, found bool, err error)
}

// asRead is a file read's answer as one value.
func asRead(content []byte, found bool, err error) (fileRead, error) {
	return fileRead{content: content, found: found}, err
}

// CommitFiles reads each file at a commit once per run: a file at a
// commit id cannot change, so its first answer is every later one.
type CommitFiles struct {
	forge FileReader
	files answers[commitFile, fileRead]
}

type commitFile struct {
	owner, repo, path, sha string
}

// NewCommitFiles builds the run's view of files at commits.
func NewCommitFiles(forge FileReader) *CommitFiles {
	return &CommitFiles{forge: forge, files: answers[commitFile, fileRead]{}}
}

// FileAt is a file at a full commit id. Any other ref is refused
// unread: a branch or a tag can move, and an answer remembered for one
// would outlive its truth.
//
//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (c *CommitFiles) FileAt(ctx context.Context, owner, repo, path, sha string) ([]byte, bool, error) {
	if !commitRE.MatchString(sha) {
		return nil, false, fmt.Errorf("%s/%s/%s at %q: the ref is not a full commit id", owner, repo, path, sha)
	}

	a := c.files.ask(commitFile{owner: owner, repo: repo, path: path, sha: sha}, func() (fileRead, error) {
		return asRead(c.forge.FileAt(ctx, owner, repo, path, sha))
	})

	return a.value.content, a.value.found, a.err
}

// classBundle is one class bundle asset as the forge answered for it:
// its bytes, or the refusal each reader records as its own finding.
type classBundle struct {
	name string
	raw  []byte
	err  error
}

// classBundles reads each named bundle asset and answers in the order
// named. Two classes may name one asset; each naming is answered.
func (r *ReleaseView) classBundles(ctx context.Context, names []string) []classBundle {
	out := make([]classBundle, 0, len(names))

	for _, name := range names {
		raw, err := r.Asset(ctx, name)
		out = append(out, classBundle{name: name, raw: raw, err: err})
	}

	return out
}

// forgeStore adapts a forge to the verify engine's Store:
// the same attestation read serves both, which is what lets a
// captured snapshot replay the deep walk byte-identically.
type forgeStore struct {
	forge gh.Forge
}

func (s forgeStore) Bundles(ctx context.Context, slug, sha256Hex string) ([]verify.StoredBundle, error) {
	owner, repo, ok := strings.Cut(slug, "/")
	if !ok {
		return nil, fmt.Errorf("store slug %q is not owner/repo", slug)
	}

	raws, err := s.forge.Attestations(ctx, owner, repo, sha256Hex)
	if err != nil {
		return nil, err
	}

	out := make([]verify.StoredBundle, 0, len(raws))
	for i, raw := range raws {
		out = append(out, verify.StoredBundle{
			URI:    fmt.Sprintf("store://%s/sha256:%s#%d", slug, sha256Hex, i),
			Bundle: raw,
		})
	}

	return out, nil
}
