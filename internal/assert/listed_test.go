package assert_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gh/ghtest"
	"github.com/monumental-archive/stele/internal/placeholder"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/shipped"
	"github.com/monumental-archive/stele/internal/verify"
)

// listingForge serves one release's files, and answers nothing else.
type listingForge struct {
	gh.Forge

	listing []gh.ReleaseAsset
	files   map[string][]byte
	// The error each read ends in: the listing's, and by an asset's name.
	listErr           error
	headErr, digestOf map[string]error
}

// listing is a release holding the files named, in order, each with its
// own name for bytes unless files says otherwise.
func listing(files map[string][]byte, names ...string) *listingForge {
	f := &listingForge{files: map[string][]byte{}}

	for _, name := range names {
		f.files[name] = []byte(name)
		if content, ok := files[name]; ok {
			f.files[name] = content
		}
	}

	f.listing = ghtest.Listing(names, f.files)

	return f
}

func (f *listingForge) ReleaseAssets(context.Context, string, string, string) ([]gh.ReleaseAsset, error) {
	return f.listing, f.listErr
}

func (f *listingForge) AssetHead(_ context.Context, _, _, _, name string, n int64) ([]byte, error) {
	return ghtest.Head(f.files[name], n), f.headErr[name]
}

func (f *listingForge) Asset(_ context.Context, _, _, _, name string) ([]byte, error) {
	return f.files[name], nil
}

func (f *listingForge) AssetSHA256(_ context.Context, _, _, _ string, a gh.ReleaseAsset) (string, error) {
	return chain.SHA256Hex(f.files[a.Name]), f.digestOf[a.Name]
}

// named is a file whose bytes are its own name.
func named(name string) verify.Subject {
	return verify.Subject{Name: name, SHA256: chain.SHA256Hex([]byte(name))}
}

// claiming is a build section whose artifacts are these entries.
func claiming(t *testing.T, entries ...string) *policy.Build {
	t.Helper()

	b := &policy.Build{}

	for _, text := range entries {
		var entry placeholder.Release
		if err := entry.UnmarshalText([]byte(text)); err != nil {
			t.Fatal(err)
		}

		b.Artifacts = append(b.Artifacts, entry)
	}

	return b
}

// TestListedRelease: a release with no manifest holds the artifacts the
// forge lists, and its inventories are the decision's candidates. A file
// that could not be read refuses the release, by name.
func TestListedRelease(t *testing.T) {
	t.Parallel()

	const (
		inventory = `{"spdxVersion": "SPDX-2.3"}`
		signed    = `{"verificationMaterial": {}, "messageSignature": {}}`
	)

	torn := errors.New("torn")
	release := func() *listingForge {
		return listing(map[string][]byte{"sbom.json": []byte(inventory)}, "a.tar.gz", "sbom.json", "b.tar.gz")
	}

	in, err := assert.ListedRelease(t.Context(), assert.NewReleaseView(release(), "acme", "widget", "v1.0.0"), nil)
	if err != nil {
		t.Fatal(err)
	}

	if got := in.Contents; !slices.Equal(got.Subjects, []verify.Subject{named("a.tar.gz"), named("b.tar.gz")}) ||
		got.Coverage != verify.CoverageListed || got.Origin != verify.OriginListing || got.Unjudged != 0 {
		t.Errorf("contents = %+v, want the two artifacts, listed", got)
	}

	want := []verify.Subject{{Name: "sbom.json", SHA256: chain.SHA256Hex([]byte(inventory))}}
	if !slices.Equal(in.SBOMs.Assets, want) || in.SBOMs.Planned != nil {
		t.Errorf("inventories = %+v, want %v and no plan", in.SBOMs, want)
	}

	for _, tt := range []struct {
		name  string
		spoil func(f *listingForge)
		build []string
		want  string
	}{
		{
			name: "the listing", spoil: func(f *listingForge) { f.listErr = torn },
			want: "the assets of acme/widget@v1.0.0 are unreadable: torn",
		},
		{
			name: "an artifact", spoil: func(f *listingForge) { f.headErr = map[string]error{"b.tar.gz": torn} },
			want: "asset b.tar.gz of acme/widget@v1.0.0 could not be read: torn",
		},
		{
			name: "an inventory's digest", spoil: func(f *listingForge) {
				f.listing[1].SHA256, f.digestOf = "", map[string]error{"sbom.json": torn}
			},
			want: "asset sbom.json of acme/widget@v1.0.0 could not be read: torn",
		},
		{
			name: "a file of bundles cut short", spoil: func(f *listingForge) {
				*f = *listing(map[string][]byte{"cut.jsonl": []byte(signed + "\n{")}, "cut.jsonl")
			},
			want: "what acme/widget@v1.0.0 carries: reading the bundles of asset cut.jsonl: jsonx: decode stream: value 2: ",
		},
		{
			name: "a line that is no bundle", spoil: func(f *listingForge) {
				*f = *listing(map[string][]byte{"odd.jsonl": []byte(signed + "\n[]")}, "odd.jsonl")
			},
			want: "what acme/widget@v1.0.0 carries: reading the bundles of asset odd.jsonl: jsonx: ",
		},
		{
			name: "a file of envelopes cut short", spoil: func(f *listingForge) {
				*f = *listing(map[string][]byte{
					"cut.jsonl": []byte(`{"payloadType": "t", "payload": "p", "signatures": []}` + "\n{"),
				}, "cut.jsonl")
			},
			want: "what acme/widget@v1.0.0 carries: reading the envelopes of asset cut.jsonl: jsonx: decode stream: value 2: ",
		},
		{
			name: "an entry that names nothing", spoil: func(*listingForge) {}, build: []string{"c-*"},
			want: "build.artifacts entry c-* names no asset of acme/widget@v1.0.0",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := release()
			tt.spoil(f)

			in, err := assert.ListedRelease(
				t.Context(), assert.NewReleaseView(f, "acme", "widget", "v1.0.0"), claiming(t, tt.build...),
			)
			if in != nil || err == nil || !strings.HasPrefix(err.Error(), tt.want) {
				t.Errorf("ListedRelease = %+v, %v, want %q", in, err, tt.want)
			}
		})
	}
}

// TestListedReleaseCarriesItsAttestations: every bundle a release carries
// of a statement is told apart and cited by its asset's address, one a
// line in a JSON-lines file; a file's signature is no attestation, and an
// attestation in no bundle is counted.
func TestListedReleaseCarriesItsAttestations(t *testing.T) {
	t.Parallel()

	const envelope = `{"payloadType": "t", "payload": "p", "signatures": []}`

	// A bundle over one payload, and one over a file's own bytes.
	over := func(payloadType, payload string) string {
		return `{"verificationMaterial": {}, "dsseEnvelope": {"payloadType": "` + payloadType + `", "payload": "` + payload +
			`"}}`
	}
	attests := func(payload string) string { return over("application/vnd.in-toto+json", payload) }

	const (
		signs = `{"verificationMaterial": {}, "messageSignature": {}}`
		// unnamed holds an envelope that says nothing of its payload.
		unnamed = `{"verificationMaterial": {}, "dsseEnvelope": {"payload": "p"}}`
	)

	f := listing(map[string][]byte{
		"two.jsonl": []byte(attests("1") + "\n" + attests("2") + "\n"),
		"one.json":  []byte(attests("3")),
		"sig.json":  []byte(signs),
		"mixed": []byte(signs + "\n" + over("text/plain", "4") + "\n" + over("application/json", "4") + "\n" +
			unnamed + "\n" + attests("5")),
		"bare.jsonl": []byte(envelope + "\n" + envelope + "\n"),
		"bare.json":  []byte(envelope),
		// A source verdict, in this module's own envelope: no build
		// provenance, and none this build cannot verify.
		"verdict.json": []byte(`{"payloadType": "t", "statement": "s", "bundle": {}}`),
	}, "a.tar.gz", "two.jsonl", "one.json", "sig.json", "mixed", "bare.jsonl", "bare.json", "verdict.json")
	for i := range f.listing {
		f.listing[i].URL = "https://dl.example/" + f.listing[i].Name
	}

	in, err := assert.ListedRelease(t.Context(), assert.NewReleaseView(f, "acme", "widget", "v1.0.0"), nil)
	if err != nil {
		t.Fatal(err)
	}

	var got []string
	for _, b := range in.Carried.Bundles {
		got = append(got, b.URI+" "+string(b.Bundle))
	}

	want := []string{
		"https://dl.example/two.jsonl " + attests("1"), "https://dl.example/two.jsonl " + attests("2"),
		"https://dl.example/one.json " + attests("3"), "https://dl.example/mixed " + attests("5"),
	}
	if !slices.Equal(got, want) || in.Carried.Envelopes != 3 {
		t.Errorf("carried %q and %d envelope(s), want %q and 3", got, in.Carried.Envelopes, want)
	}

	if !slices.Equal(in.Contents.Subjects, []verify.Subject{named("a.tar.gz")}) {
		t.Errorf("subjects = %v, want the artifact alone", in.Contents.Subjects)
	}
}

// TestSelectArtifacts: the build claims what its entries name, once each
// and in the forge's order, and the rest is counted.
func TestSelectArtifacts(t *testing.T) {
	t.Parallel()

	c := verify.Coords{Owner: "acme", Repo: "widget", Tag: "v1.0.0"}

	var listed []shipped.Artifact
	for _, name := range []string{"install.sh", "widget-v1.0.0-linux", "widget-v1.0.0-mac", "widget-1.0.0.crate"} {
		listed = append(listed, shipped.Artifact{Name: name, SHA256: named(name).SHA256})
	}

	for _, tt := range []struct {
		name     string
		entries  []string
		want     []verify.Subject
		unjudged int
		origin   verify.Origin
		refusal  string
	}{
		{
			name: "no entry", origin: verify.OriginListing,
			want: []verify.Subject{
				named("install.sh"), named("widget-v1.0.0-linux"), named("widget-v1.0.0-mac"), named("widget-1.0.0.crate"),
			},
		},
		{
			name: "one entry", entries: []string{"{repo}-{tag}-*"},
			want: []verify.Subject{named("widget-v1.0.0-linux"), named("widget-v1.0.0-mac")}, unjudged: 2,
			origin: verify.OriginDeclared,
		},
		{
			name: "two entries, both naming one artifact", entries: []string{"{repo}-{version}.crate", "widget-*"},
			want: []verify.Subject{
				named("widget-v1.0.0-linux"), named("widget-v1.0.0-mac"), named("widget-1.0.0.crate"),
			}, unjudged: 1, origin: verify.OriginDeclared,
		},
		{
			name: "a second entry that names nothing", entries: []string{"widget-*", "{owner}-*"},
			refusal: "build.artifacts entry acme-* names no asset of acme/widget@v1.0.0",
		},
		{
			name: "an entry that is no pattern", entries: []string{"["},
			refusal: "build.artifacts entry [: syntax error in pattern",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := assert.SelectArtifacts(c, listed, claiming(t, tt.entries...))

			if tt.refusal != "" {
				if got != nil || err == nil || err.Error() != tt.refusal {
					t.Errorf("SelectArtifacts = %+v, %v, want %q", got, err, tt.refusal)
				}

				return
			}

			if err != nil || !slices.Equal(got.Subjects, tt.want) || got.Unjudged != tt.unjudged ||
				got.Origin != tt.origin || got.Coverage != verify.CoverageListed {
				t.Errorf("SelectArtifacts = %+v, %v, want %v and %d unjudged", got, err, tt.want, tt.unjudged)
			}
		})
	}
}
