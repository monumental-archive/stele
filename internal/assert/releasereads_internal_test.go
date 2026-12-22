// The release view and the commit-file view: each thing is asked of the
// forge once, and a refusal is remembered as one. Beside them, the
// adapter between a forge and the engine's Store.

package assert

import (
	"context"
	"errors"
	"fmt"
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

func (f attestationForge) Attestations(context.Context, string, string, string) ([]jsonx.Raw, error) {
	return f.bundles, f.err
}

func TestForgeStore(t *testing.T) {
	t.Parallel()

	digest := strings.Repeat("a", 64)

	t.Run("a slug that is not owner/repo refuses", func(t *testing.T) {
		t.Parallel()

		_, err := forgeStore{forge: attestationForge{}}.Bundles(t.Context(), "solo", digest)
		if err == nil || !strings.Contains(err.Error(), `store slug "solo" is not owner/repo`) {
			t.Fatalf("Bundles = %v, want the slug refused by name", err)
		}
	})

	t.Run("bundles arrive addressed", func(t *testing.T) {
		t.Parallel()

		f := attestationForge{bundles: []jsonx.Raw{jsonx.Raw(`{"a":1}`), jsonx.Raw(`{"b":2}`)}}

		out, err := forgeStore{forge: f}.Bundles(t.Context(), "acme/widget", digest)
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

		_, err := (forgeStore{forge: attestationForge{err: torn}}).Bundles(t.Context(), "acme/widget", digest)
		if !errors.Is(err, torn) {
			t.Fatalf("Bundles = %v, want the forge's own refusal", err)
		}
	})
}

// tallyForge serves what is named "held", refuses the rest numbering
// its refusals, and lists its reads.
type tallyForge struct {
	gh.Forge

	asked []string
}

func (f *tallyForge) ReleaseAssets(context.Context, string, string, string) ([]string, error) {
	_, err := f.answer("listing")

	return nil, err
}

func (f *tallyForge) Asset(_ context.Context, _, _, _, name string) ([]byte, error) {
	return f.answer(name)
}

// FileAt answers a 404 for "absent": an answer, and remembered as one.
//
//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (f *tallyForge) FileAt(_ context.Context, _, _, path, ref string) ([]byte, bool, error) {
	if path == "absent" {
		f.asked = append(f.asked, path)

		return nil, false, nil
	}

	content, err := f.answer(path)

	return append(content, "@"+ref...), err == nil, err
}

func (f *tallyForge) TagCommit(context.Context, string, string, string) (string, error) {
	_, err := f.answer("tag")

	return "", err
}

func (f *tallyForge) answer(name string) ([]byte, error) {
	f.asked = append(f.asked, name)

	if name != "held" {
		return nil, fmt.Errorf("%s torn, refusal %d", name, len(f.asked))
	}

	return []byte("bytes"), nil
}

// TestClassBundles: two classes may name one asset. Each naming is
// answered, with the bytes or the refusal, and the asset is read once.
func TestClassBundles(t *testing.T) {
	t.Parallel()

	f := &tallyForge{}
	got := NewReleaseView(f, NewCommitFiles(f), "acme", "widget", "v1.0.0").
		classBundles(t.Context(), []string{"held", "lost", "held", "lost"})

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
			if b.err == nil || b.err.Error() != "lost torn, refusal 2" {
				t.Errorf("answer %d = %v, want the first refusal", i, b.err)
			}
		default:
			t.Errorf("answer %d names %q", i, b.name)
		}
	}
}

// TestReleaseViewRemembersRefusals: a read that failed is asked once,
// and every later reader is given that same refusal.
func TestReleaseViewRemembersRefusals(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		read func(rel *ReleaseView, roots *PinRoots) error
		want string
	}{
		{
			name: "the asset listing",
			read: func(rel *ReleaseView, _ *PinRoots) error {
				_, err := rel.Assets(t.Context())

				return err
			},
			want: "listing torn, refusal 1",
		},
		{
			name: "an asset",
			read: func(rel *ReleaseView, _ *PinRoots) error {
				_, err := rel.Asset(t.Context(), "lost")

				return err
			},
			want: "lost torn, refusal 1",
		},
		{
			name: "a file at the tag",
			read: func(rel *ReleaseView, _ *PinRoots) error {
				_, _, err := rel.FileAtTag(t.Context(), "lost")

				return err
			},
			want: "lost torn, refusal 1",
		},
		{
			name: "the signing pins",
			read: func(rel *ReleaseView, roots *PinRoots) error {
				_, err := rel.signingPins(t.Context(), roots)

				return err
			},
			want: "the tag's commit is unreadable: tag torn, refusal 1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := &tallyForge{}
			rel := NewReleaseView(f, NewCommitFiles(f), "acme", "widget", "v1.0.0")
			roots := &PinRoots{Tags: f, SelfSigned: true}

			for range 2 {
				if err := tc.read(rel, roots); err == nil || err.Error() != tc.want {
					t.Errorf("read = %v, want %q both times", err, tc.want)
				}
			}

			if len(f.asked) != 1 {
				t.Errorf("the forge was asked %v, want once", f.asked)
			}
		})
	}
}

// TestCommitFiles: a full commit id is read once, whatever the answer,
// and any other ref is refused unread.
func TestCommitFiles(t *testing.T) {
	t.Parallel()

	sha1, sha256 := strings.Repeat("a", 40), strings.Repeat("b", 64)

	for _, tc := range []struct {
		name, path, sha string
		content         string
		found           bool
		refusal         string
		asked           int
	}{
		{name: "a file at a commit", path: "held", sha: sha1, content: "bytes@" + sha1, found: true, asked: 1},
		{
			name: "a commit in the longer object format", path: "held", sha: sha256,
			content: "bytes@" + sha256, found: true, asked: 1,
		},
		{name: "a file absent at the commit", path: "absent", sha: sha1, asked: 1},
		{name: "a refused read", path: "lost", sha: sha1, refusal: "lost torn, refusal 1", asked: 1},
		{
			name: "a tag", path: "held", sha: "v1.0.0",
			refusal: `acme/canon/held at "v1.0.0": the ref is not a full commit id`,
		},
		{
			name: "an abbreviated commit", path: "held", sha: sha1[:12],
			refusal: `acme/canon/held at "aaaaaaaaaaaa": the ref is not a full commit id`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := &tallyForge{}
			files := NewCommitFiles(f)

			for range 2 {
				content, found, err := files.FileAt(t.Context(), "acme", "canon", tc.path, tc.sha)

				var refusal string
				if err != nil {
					refusal = err.Error()
				}

				if refusal != tc.refusal {
					t.Errorf("refusal = %q, want %q both times", refusal, tc.refusal)
				}

				if err == nil && (string(content) != tc.content || found != tc.found) {
					t.Errorf("FileAt = %q, %v, want %q, %v", content, found, tc.content, tc.found)
				}
			}

			if len(f.asked) != tc.asked {
				t.Errorf("the forge was asked %d times, want %d", len(f.asked), tc.asked)
			}
		})
	}

	t.Run("each file at each commit is its own question", func(t *testing.T) {
		t.Parallel()

		f := &tallyForge{}
		files := NewCommitFiles(f)

		for _, q := range [][4]string{
			{"acme", "canon", "held", sha1},
			{"other", "canon", "held", sha1},
			{"acme", "other", "held", sha1},
			{"acme", "canon", "absent", sha1},
			{"acme", "canon", "held", sha256},
		} {
			if _, _, err := files.FileAt(t.Context(), q[0], q[1], q[2], q[3]); err != nil {
				t.Fatalf("FileAt(%v) = %v", q, err)
			}
		}

		if len(f.asked) != 5 {
			t.Errorf("the forge was asked %d times for 5 different files", len(f.asked))
		}
	})
}
