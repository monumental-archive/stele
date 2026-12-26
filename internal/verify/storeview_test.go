// The read-once view (stele#574): one release's evidence is read from
// the store once, and every pass takes that answer.

package verify_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/monumental-archive/stele/internal/verify"
)

// countingStore is a Store that counts the reads each digest cost.
type countingStore struct {
	fakeStore

	reads map[string]int
}

func (s countingStore) Bundles(
	ctx context.Context, slug, sha256Hex string, absence verify.Absence,
) ([]verify.StoredBundle, error) {
	s.reads[slug+"@"+sha256Hex]++

	return s.fakeStore.Bundles(ctx, slug, sha256Hex, absence)
}

// TestReleaseReadsEachStoreOnce: the provenance pass and the decision
// pass both need the SBOM's bundles when the SBOM is also a release
// subject, and the store is asked for them once.
func TestReleaseReadsEachStoreOnce(t *testing.T) {
	t.Parallel()

	w := newReleaseWorld()
	w.build(t)

	store := countingStore{w.store, map[string]int{}}

	if _, err := verify.Release(
		t.Context(), loadPolicy(t), coords, w.published(), pins, verify.NewStoreView(store), fakeBV{}, discardLog,
	); err != nil {
		t.Fatalf("Release = %v", err)
	}

	for _, s := range w.subjects {
		if got := store.reads[coords.Slug()+"@"+s.SHA256]; got != 1 {
			t.Errorf("the store was read %d times for %s, want once", got, s.Name)
		}
	}
}

// refusingStore refuses every digest, saying which ask this was.
type refusingStore struct{ asked int }

func (s *refusingStore) Bundles(context.Context, string, string, verify.Absence) ([]verify.StoredBundle, error) {
	s.asked++

	return nil, fmt.Errorf("refusal %d", s.asked)
}

// TestStoreView: the view's answer is the store's first one, kept per
// repository and digest.
func TestStoreView(t *testing.T) {
	t.Parallel()

	t.Run("a refused digest is asked once and refused the same twice", func(t *testing.T) {
		t.Parallel()

		store := &refusingStore{}
		view := verify.NewStoreView(store)

		_, first := view.Bundles(t.Context(), "acme/widget", "d1")
		_, second := view.Bundles(t.Context(), "acme/widget", "d1")

		if first == nil || !errors.Is(second, first) {
			t.Errorf("the second ask = %v, want the first refusal %v", second, first)
		}

		if store.asked != 1 {
			t.Errorf("the store was asked %d times, want once", store.asked)
		}
	})

	t.Run("an absence taken at once is asked about again by a reader that waits", func(t *testing.T) {
		t.Parallel()

		store := countingStore{fakeStore{}, map[string]int{}}
		view := verify.NewStoreView(store)

		for i, tt := range []struct {
			ask   func(context.Context, string, string) ([]verify.StoredBundle, error)
			reads int
		}{{view.BundlesNow, 1}, {view.BundlesNow, 1}, {view.Bundles, 2}, {view.Bundles, 2}, {view.BundlesNow, 2}} {
			if _, err := tt.ask(t.Context(), "acme/widget", "d1"); !errors.Is(err, verify.ErrNothingStored) {
				t.Errorf("ask %d = %v, want nothing stored", i, err)
			}

			if got := store.reads["acme/widget@d1"]; got != tt.reads {
				t.Errorf("after ask %d the store was read %d time(s), want %d", i, got, tt.reads)
			}
		}
	})

	t.Run("a refusal taken in a hurry is every later answer", func(t *testing.T) {
		t.Parallel()

		store := &refusingStore{}
		view := verify.NewStoreView(store)

		_, first := view.BundlesNow(t.Context(), "acme/widget", "d1")
		if _, second := view.Bundles(t.Context(), "acme/widget", "d1"); !errors.Is(second, first) || store.asked != 1 {
			t.Errorf("the second ask = %v after %d read(s), want %v after one", second, store.asked, first)
		}
	})

	t.Run("bundles are read once and returned on every ask", func(t *testing.T) {
		t.Parallel()

		held := fakeStore{bundles: map[string][]verify.StoredBundle{"d1": {{URI: "u", Bundle: []byte("b")}}}}
		store := countingStore{held, map[string]int{}}
		view := verify.NewStoreView(store)

		for ask := range 2 {
			got, err := view.Bundles(t.Context(), "acme/widget", "d1")
			if err != nil || len(got) != 1 || got[0].URI != "u" || string(got[0].Bundle) != "b" {
				t.Errorf("ask %d = %v, %v, want the stored bundle", ask, got, err)
			}
		}

		if got := store.reads["acme/widget@d1"]; got != 1 {
			t.Errorf("the store was read %d times, want once", got)
		}
	})

	t.Run("another digest and another repository are other questions", func(t *testing.T) {
		t.Parallel()

		store := &refusingStore{}
		view := verify.NewStoreView(store)

		for i, q := range [][2]string{{"acme/widget", "d1"}, {"acme/widget", "d2"}, {"acme/gadget", "d1"}} {
			want := fmt.Sprintf("refusal %d", i+1)
			if _, err := view.Bundles(t.Context(), q[0], q[1]); err == nil || err.Error() != want {
				t.Errorf("%v = %v, want %q", q, err, want)
			}
		}
	})
}
