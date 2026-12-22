// What one release's legs read from the forge in common (stele#574).
// Presence and full depth ask some of the same questions of one
// release; each is asked of the forge once, on first need, and every
// leg takes that answer.

package assert

import (
	"fmt"
	"strings"
	"sync"

	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/verify"
)

// releaseReads is one release's shared reads, built when the walk
// reaches the release and dropped when it leaves, so the run holds one
// release's evidence at a time.
type releaseReads struct {
	// store is the attestation store, for the presence check and both
	// halves of the engine.
	store *verify.StoreView
	// bundles are the present class bundles, for the presence check and
	// the subject derivation.
	bundles func() []classBundle
	// pins are the release's signing pins, for the release check and the
	// source verdict.
	pins func() (verify.Pins, error)
}

// reads prepares one release's shared reads, making none of them.
func (w *evidenceWalk) reads(repo, tag string, bundles []string) *releaseReads {
	return &releaseReads{
		store:   verify.NewStoreView(forgeStore{forge: w.forge}),
		bundles: sync.OnceValue(func() []classBundle { return readClassBundles(w.forge, w.org, repo, tag, bundles) }),
		pins:    sync.OnceValues(func() (verify.Pins, error) { return w.resolvePins(repo, tag) }),
	}
}

// classBundle is one class bundle asset as the forge answered for it:
// its bytes, or the refusal each reader records as its own finding.
type classBundle struct {
	name string
	raw  []byte
	err  error
}

// readClassBundles downloads each named bundle asset once and answers
// in the order named. Two classes may name one asset; it is still one
// download, and each naming is answered.
func readClassBundles(f AssetReader, owner, repo, tag string, names []string) []classBundle {
	read := make(map[string]classBundle, len(names))
	out := make([]classBundle, 0, len(names))

	for _, name := range names {
		b, ok := read[name]
		if !ok {
			b.name = name
			b.raw, b.err = f.Asset(owner, repo, tag, name)
			read[name] = b
		}

		out = append(out, b)
	}

	return out
}

// forgeStore adapts the walk's forge to the verify engine's Store:
// the same attestation read serves both, which is what lets a
// captured snapshot replay the deep walk byte-identically.
type forgeStore struct {
	forge gh.Forge
}

func (s forgeStore) Bundles(slug, sha256Hex string) ([]verify.StoredBundle, error) {
	owner, repo, ok := strings.Cut(slug, "/")
	if !ok {
		return nil, fmt.Errorf("store slug %q is not owner/repo", slug)
	}

	raws, err := s.forge.Attestations(owner, repo, sha256Hex)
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
