// The adapter between the walk's forge and the engine's Store, and the
// one download a class bundle costs.

package assert

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/jsonx"
)

// attestationForge is a forge that serves attestations and nothing
// else: any other read panics on the nil interface it embeds.
type attestationForge struct {
	gh.Forge

	bundles []jsonx.Raw
	err     error
}

func (f attestationForge) Attestations(string, string, string) ([]jsonx.Raw, error) {
	return f.bundles, f.err
}

func TestForgeStore(t *testing.T) {
	t.Parallel()

	digest := strings.Repeat("a", 64)

	t.Run("a slug that is not owner/repo refuses", func(t *testing.T) {
		t.Parallel()

		_, err := forgeStore{forge: attestationForge{}}.Bundles("solo", digest)
		if err == nil || !strings.Contains(err.Error(), `store slug "solo" is not owner/repo`) {
			t.Fatalf("Bundles = %v, want the slug refused by name", err)
		}
	})

	t.Run("bundles arrive addressed", func(t *testing.T) {
		t.Parallel()

		f := attestationForge{bundles: []jsonx.Raw{jsonx.Raw(`{"a":1}`), jsonx.Raw(`{"b":2}`)}}

		out, err := forgeStore{forge: f}.Bundles("acme/widget", digest)
		if err != nil || len(out) != 2 {
			t.Fatalf("Bundles = %d, %v", len(out), err)
		}

		if want := "store://acme/widget/sha256:" + digest + "#1"; out[1].URI != want || string(out[1].Bundle) != `{"b":2}` {
			t.Fatalf("second bundle = %s %s, want %s — the verdict must be able to name its evidence by address",
				out[1].URI, out[1].Bundle, want)
		}
	})

	// A forge that cannot read must surface as a refusal, never as an
	// empty bundle list read as "nothing attested".
	t.Run("the forge's refusal is carried", func(t *testing.T) {
		t.Parallel()

		torn := errors.New("store torn")

		if _, err := (forgeStore{forge: attestationForge{err: torn}}).Bundles("acme/widget", digest); !errors.Is(err, torn) {
			t.Fatalf("Bundles = %v, want the forge's own refusal", err)
		}
	})
}

// tallyAssets serves one asset, refuses the rest, and lists its reads.
type tallyAssets struct{ asked []string }

func (a *tallyAssets) Asset(_, _, _, name string) ([]byte, error) {
	a.asked = append(a.asked, name)

	if name != "held" {
		return nil, errors.New(name + " torn")
	}

	return []byte("bytes"), nil
}

// TestReadClassBundles: two classes may name one asset. Each naming is
// answered, with the bytes or the refusal, and the asset is read once.
func TestReadClassBundles(t *testing.T) {
	t.Parallel()

	f := &tallyAssets{}
	got := readClassBundles(f, "acme", "widget", "v1.0.0", []string{"held", "lost", "held", "lost"})

	if !slices.Equal(f.asked, []string{"held", "lost"}) {
		t.Errorf("read %v, want each asset once", f.asked)
	}

	if len(got) != 4 {
		t.Fatalf("answered %d of 4 namings", len(got))
	}

	for i, b := range got {
		switch b.name {
		case "held":
			if string(b.raw) != "bytes" || b.err != nil {
				t.Errorf("answer %d = %q, %v, want the bytes", i, b.raw, b.err)
			}
		case "lost":
			if b.err == nil || b.err.Error() != "lost torn" {
				t.Errorf("answer %d = %v, want the refusal", i, b.err)
			}
		default:
			t.Errorf("answer %d names %q", i, b.name)
		}
	}
}
