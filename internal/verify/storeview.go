// The read-once view of an attestation store (stele#574). Every pass
// of the engine asks for all the bundles over a digest and keeps its
// own kind, so without this each pass would cost the forge a read of
// the same answer.

package verify

import "context"

// StoreView answers what a Store answers, asking it once: the first
// answer for a repository and digest, bundles or refusal, is every
// later one. One view serves one release and is dropped with it, so
// what it remembers never outlives the question.
//
// The engine's entry points take this type and not a Store, so no
// caller can hand them a store that forgets. A view takes no lock, and
// every reader is handed the same slice, which none may change.
type StoreView struct {
	store   Store
	answers map[storeQuestion]storeAnswer
}

type storeQuestion struct {
	slug, sha256Hex string
}

type storeAnswer struct {
	bundles []StoredBundle
	err     error
}

// NewStoreView builds the view of one release's evidence over a store.
// A store that waits out a publication delay belongs beneath it: the
// view remembers that store's final answer.
func NewStoreView(store Store) *StoreView {
	return &StoreView{store: store, answers: map[storeQuestion]storeAnswer{}}
}

// Bundles is the store's answer for one digest, read on first asking.
func (v *StoreView) Bundles(ctx context.Context, slug, sha256Hex string) ([]StoredBundle, error) {
	q := storeQuestion{slug: slug, sha256Hex: sha256Hex}

	a, asked := v.answers[q]
	if !asked {
		a.bundles, a.err = v.store.Bundles(ctx, slug, sha256Hex)
		v.answers[q] = a
	}

	return a.bundles, a.err
}
