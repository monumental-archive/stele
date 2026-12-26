package shipped_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gh/ghtest"
	"github.com/monumental-archive/stele/internal/shipped"
)

// forge serves one release: acme/widget at v1.0.0.
type forge struct {
	listing []gh.ReleaseAsset
	files   map[string][]byte
	// The error each read of an asset ends in, by its name.
	listErr                    error
	headErrs, errs, digestErrs map[string]error

	// whole and hashed are the assets asked for in full, and for their
	// digest, in order.
	whole, hashed []string
}

var errElsewhere = errors.New("asked for another release")

func isRelease(owner, repo, tag string) bool {
	return owner == "acme" && repo == "widget" && tag == "v1.0.0"
}

func (f *forge) ReleaseAssets(_ context.Context, owner, repo, tag string) ([]gh.ReleaseAsset, error) {
	if !isRelease(owner, repo, tag) {
		return nil, errElsewhere
	}

	return f.listing, f.listErr
}

func (f *forge) AssetHead(_ context.Context, owner, repo, tag, name string, n int64) ([]byte, error) {
	if !isRelease(owner, repo, tag) || n != 512 {
		return nil, errElsewhere
	}

	if err := f.headErrs[name]; err != nil {
		return nil, err
	}

	return ghtest.Head(f.files[name], n), nil
}

func (f *forge) Asset(_ context.Context, owner, repo, tag, name string) ([]byte, error) {
	if !isRelease(owner, repo, tag) {
		return nil, errElsewhere
	}

	f.whole = append(f.whole, name)

	return f.files[name], f.errs[name]
}

func (f *forge) AssetSHA256(_ context.Context, owner, repo, tag string, asset gh.ReleaseAsset) (string, error) {
	if !isRelease(owner, repo, tag) {
		return "", errElsewhere
	}

	f.hashed = append(f.hashed, asset.Name)

	if err := f.digestErrs[asset.Name]; err != nil {
		return "", err
	}

	return chain.SHA256Hex(f.files[asset.Name]), nil
}

// one is a forge whose release has the one asset, named so that its name
// says nothing of what it is.
func one(content string) *forge {
	files := map[string][]byte{"asset": []byte(content)}

	return &forge{listing: ghtest.Listing([]string{"asset"}, files), files: files}
}

const digest = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

// TestReadSaysWhatEachAssetIs: a document is what its own members say it
// is, an artifact is everything else, and only an asset whose first
// bytes could be a document's is asked for whole.
func TestReadSaysWhatEachAssetIs(t *testing.T) {
	t.Parallel()

	recorded, err := os.ReadFile("testdata/envelope-line-seed.jsonl")
	if err != nil {
		t.Fatal(err)
	}

	verdict, err := os.ReadFile("testdata/signed-statement-seed.jsonl")
	if err != nil {
		t.Fatal(err)
	}

	const (
		mark       = "\ufeff"
		dependency = `{"spdxVersion":"SPDX-2.3","packages":[]}`
		bundle     = `{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json",` +
			`"verificationMaterial":{},"dsseEnvelope":{}}`
	)

	// The first record's name runs past the bytes that are read first.
	long := digest + "  " + strings.Repeat("n", 600) + "\n"

	for _, tt := range []struct {
		name, content string
		// kind is the document it is, and empty for an artifact.
		kind shipped.Kind
		// read is whether an artifact had to be read whole to know.
		read bool
	}{
		{name: "gzip bytes", content: "\x1f\x8b\x08\x00 bytes"},
		{name: "no bytes", content: ""},
		{name: "white space", content: strings.Repeat(" ", 600) + dependency},
		{name: "prose", content: "# widget\n\n" + digest + "  widget\n"},
		{name: "prose that holds a format's marker", content: `see "spdxVersion", "payloadType" and openvex.dev/ns`},
		{name: "an SPDX document", content: dependency, kind: shipped.Inventory},
		{name: "a CycloneDX document", content: `{"bomFormat":"CycloneDX"}`, kind: shipped.Inventory},
		{name: "one indented over lines", content: "{\n  \"bomFormat\": \"CycloneDX\"\n}\n", kind: shipped.Inventory},
		{name: "a bundle", content: bundle, kind: shipped.Bundle},
		{
			name: "a bundle that signs a file", content: `{"verificationMaterial":{},"messageSignature":{}}`,
			kind: shipped.Bundle,
		},
		{name: "a JSON-lines file of bundles", content: bundle + "\n" + bundle + "\n", kind: shipped.Bundle},
		{name: "one opening with a blank line", content: "\n" + bundle + "\n" + bundle, kind: shipped.Bundle},
		{name: "a bare DSSE envelope", content: string(recorded), kind: shipped.Envelope},
		{
			name: "a JSON-lines file of envelopes", content: string(recorded) + string(recorded), kind: shipped.Envelope,
		},
		{
			name: "an evidence manifest", content: `{"schema":5,"classes":["go"],"entries":[]}`,
			kind: shipped.EvidenceManifest,
		},
		{
			name: "an OpenVEX document", content: `{"@context":"https://openvex.dev/ns/v0.2.0","statements":[]}`,
			kind: shipped.TriageDecision,
		},
		{
			name: "an OpenVEX document of the first version", content: `{"@context":"https://openvex.dev/ns"}`,
			kind: shipped.TriageDecision,
		},
		{name: "a checksum file", content: digest + "  a\n" + digest + " *b\n", kind: shipped.DigestManifest},
		{name: "a checksum file of one long name", content: long, kind: shipped.DigestManifest},
		{
			name: "a document behind a byte-order mark and blank lines", content: mark + "\r\n\t\n " + dependency,
			kind: shipped.Inventory,
		},
		{
			name: "a checksum file behind a byte-order mark", content: mark + "\n" + digest + "  a\r\n",
			kind: shipped.DigestManifest,
		},
		{name: "a checksum file with a line that is none", content: digest + "  a\nsigned\n", read: true},
		{name: "a JSON document that is none of them", content: `{"name":"widget","version":"1.0.0"}`, read: true},
		{name: "a JSON array", content: `[` + dependency + `]`},
		{name: "a detached signature", content: "0E\x02\x21\x00"},
		{name: "a minisign file", content: "untrusted comment: signature\nRUQ=\n"},
		{name: "JSON that ends early", content: `{"spdxVersion":"SPDX-2.3"`, read: true},
		{name: "a member below the top", content: `{"data":{"bomFormat":"CycloneDX","dsseEnvelope":{}}}`, read: true},
		{name: "a marker in a value", content: `{"about":"\"spdxVersion\" openvex.dev/ns"}`, read: true},
		{name: "a JSON-lines file that opens as an inventory", content: dependency + "\n" + bundle, read: true},
		{name: "a manifest of no classes", content: `{"schema":5,"entries":[]}`, read: true},
		{name: "a manifest of no entries", content: `{"schema":5,"classes":[]}`, read: true},
		{name: "a manifest of no schema", content: `{"classes":[],"entries":[]}`, read: true},
		{name: "this module's own envelope", content: string(verdict), kind: shipped.SignedStatement},
		{name: "an envelope with no bundle in it", content: `{"payloadType":"a","statement":""}`, read: true},
		{name: "a bundle and no statement", content: `{"payloadType":"a","bundle":{}}`, read: true},
		{name: "a statement of no type", content: `{"statement":"","bundle":{}}`, read: true},
		{name: "a bundle that signs nothing", content: `{"verificationMaterial":{}}`, read: true},
		{name: "an attestation with nothing to verify it by", content: `{"dsseEnvelope":{}}`, read: true},
		{name: "a signature with nothing to verify it by", content: `{"messageSignature":{}}`, read: true},
		{name: "an envelope of no payload", content: `{"payloadType":"a","signatures":[]}`, read: true},
		{name: "an envelope of no signatures", content: `{"payloadType":"a","payload":""}`, read: true},
		{name: "an envelope of no type", content: `{"payload":"","signatures":[]}`, read: true},
		{name: "another JSON-LD context", content: `{"@context":"https://spdx.org/rdf/3.0.1/"}`, read: true},
		{name: "a context that is no address", content: `{"@context":["https://openvex.dev/ns"]}`, read: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := one(tt.content)

			got, err := shipped.Read(t.Context(), f, "acme", "widget", "v1.0.0")
			if err != nil || len(got.Unread) != 0 || len(got.Artifacts)+len(got.Documents) != 1 {
				t.Fatalf("Read = %+v, %v, want the one asset", got, err)
			}

			if asked := len(f.whole) == 1; asked != (tt.read || tt.kind != "") {
				t.Errorf("asked for the whole of it: %v, want %v", asked, !asked)
			}

			if tt.kind == "" {
				want := shipped.Artifact{Name: "asset", SHA256: chain.SHA256Hex([]byte(tt.content))}
				if !slices.Equal(got.Artifacts, []shipped.Artifact{want}) {
					t.Errorf("Read = %+v, want the artifact %+v", got, want)
				}

				return
			}

			if len(got.Documents) != 1 {
				t.Fatalf("Read = %+v, want a document", got)
			}

			d := got.Documents[0]
			if d.Kind != tt.kind || d.Asset != f.listing[0] || string(d.Content) != strings.TrimPrefix(tt.content, mark) {
				t.Errorf("document = %s %+v %q, want %s %+v", d.Kind, d.Asset, d.Content, tt.kind, f.listing[0])
			}
		})
	}
}

// TestReadKeepsWhatItCouldNotRead: an asset a read of which failed is in
// the answer with that read's error, and the assets after it are read.
func TestReadKeepsWhatItCouldNotRead(t *testing.T) {
	t.Parallel()

	refused := errors.New("HTTP 403")
	files := map[string][]byte{
		"cut.json": []byte(`{"bomFormat":"CycloneDX"}`), "grown.json": []byte(`{"bomFormat":"CycloneDX"}`),
		"head": []byte("\x7fELF"), "hash": []byte("\x7fELF"),
		"last": []byte("\x7fELF last"), "torn.json": []byte(`{"bomFormat":"CycloneDX"}`),
	}
	f := &forge{
		listing:  ghtest.Listing([]string{"cut.json", "grown.json", "head", "hash", "torn.json", "last"}, files),
		files:    files,
		headErrs: map[string]error{"head": refused}, errs: map[string]error{"torn.json": refused},
		digestErrs: map[string]error{"hash": refused},
	}
	f.listing[0].Size++
	f.listing[1].Size--
	f.listing[3].SHA256 = ""

	got, err := shipped.Read(t.Context(), f, "acme", "widget", "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}

	want := []shipped.Artifact{{Name: "last", SHA256: chain.SHA256Hex(files["last"])}}
	if !slices.Equal(got.Artifacts, want) || len(got.Documents) != 0 || len(got.Unread) != 5 {
		t.Fatalf("Read = %+v, want one artifact and five unread", got)
	}

	for i, want := range []string{
		"the forge served 25 byte(s) of the 26 its listing states",
		"the forge served 25 byte(s) of the 24 its listing states", "HTTP 403", "HTTP 403", "HTTP 403",
	} {
		if u := got.Unread[i]; u.Asset != f.listing[i] || u.Err == nil || u.Err.Error() != want {
			t.Errorf("unread %d = %+v, want %+v and %q", i, u, f.listing[i], want)
		}
	}
}

// TestReadIsTheWholeRelease: every asset listed is in the answer, each
// kind in the forge's own order, whatever stands before it.
func TestReadIsTheWholeRelease(t *testing.T) {
	t.Parallel()

	names := []string{"z.json", "z.bin", "a.json", "a.bin"}
	files := map[string][]byte{
		"z.json": []byte(`{"bomFormat":"CycloneDX"}`), "z.bin": []byte("\x7fELF z"),
		"a.json": []byte(`{"spdxVersion":"SPDX-2.3"}`), "a.bin": []byte("\x7fELF a"),
	}
	f := &forge{listing: ghtest.Listing(names, files), files: files}

	got, err := shipped.Read(t.Context(), f, "acme", "widget", "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}

	artifacts := []shipped.Artifact{
		{Name: "z.bin", SHA256: chain.SHA256Hex(files["z.bin"])}, {Name: "a.bin", SHA256: chain.SHA256Hex(files["a.bin"])},
	}
	if !slices.Equal(got.Artifacts, artifacts) || len(got.Unread) != 0 {
		t.Errorf("Read = %+v, want the artifacts %+v and none unread", got, artifacts)
	}

	if d := got.Documents; len(d) != 2 || d[0].Asset.Name != "z.json" || d[1].Asset.Name != "a.json" {
		t.Errorf("documents = %+v, want z.json and a.json", d)
	}
}

// TestReadNeedsTheListing: a release whose assets the forge will not
// list is no release with none.
func TestReadNeedsTheListing(t *testing.T) {
	t.Parallel()

	refused := errors.New("HTTP 502")

	got, err := shipped.Read(t.Context(), &forge{listErr: refused}, "acme", "widget", "v1.0.0")
	if got != nil || !errors.Is(err, refused) {
		t.Errorf("Read = %+v, %v, want the forge's own refusal", got, err)
	}
}

// TestDigest: the forge's statement is the digest, and the bytes are
// asked for only where it states none.
func TestDigest(t *testing.T) {
	t.Parallel()

	f := one("\x7fELF")
	stated := gh.ReleaseAsset{Name: "asset", Size: 4, SHA256: digest}
	unstated := gh.ReleaseAsset{Name: "asset", Size: 4}

	if got, err := shipped.Digest(t.Context(), f, "acme", "widget", "v1.0.0", stated); err != nil || got != digest ||
		f.hashed != nil {
		t.Errorf("Digest = %q, %v after hashing %q, want the stated one and none hashed", got, err, f.hashed)
	}

	want := chain.SHA256Hex([]byte("\x7fELF"))
	if got, err := shipped.Digest(t.Context(), f, "acme", "widget", "v1.0.0", unstated); err != nil || got != want {
		t.Errorf("Digest = %q, %v, want %q", got, err, want)
	}

	// An artifact's digest is this one.
	f.listing[0].SHA256 = ""

	got, err := shipped.Read(t.Context(), f, "acme", "widget", "v1.0.0")
	if err != nil || !slices.Equal(got.Artifacts, []shipped.Artifact{{Name: "asset", SHA256: want}}) || f.whole != nil {
		t.Errorf("Read = %+v, %v after reading %q whole, want the digest of the bytes", got, err, f.whole)
	}
}

// TestOf: the documents of a kind are those and no others, in order.
func TestOf(t *testing.T) {
	t.Parallel()

	r := &shipped.Release{Documents: []shipped.Document{
		{Asset: gh.ReleaseAsset{Name: "b"}, Kind: shipped.Inventory},
		{Asset: gh.ReleaseAsset{Name: "c"}, Kind: shipped.Bundle},
		{Asset: gh.ReleaseAsset{Name: "d"}, Kind: shipped.TriageDecision},
		{Asset: gh.ReleaseAsset{Name: "a"}, Kind: shipped.Inventory},
	}}

	got := r.Of(shipped.Inventory)
	if len(got) != 2 || got[0].Asset.Name != "b" || got[1].Asset.Name != "a" {
		t.Errorf("Of(Inventory) = %+v, want b and a", got)
	}
}

// FuzzRead: whatever bytes a release publishes, each asset is in exactly
// one place, an artifact under the digest of its bytes and a document
// with the bytes it was read from.
func FuzzRead(f *testing.F) {
	recorded, err := os.ReadFile("testdata/envelope-line-seed.jsonl")
	if err != nil {
		f.Fatal(err)
	}

	verdict, err := os.ReadFile("testdata/signed-statement-seed.jsonl")
	if err != nil {
		f.Fatal(err)
	}

	f.Add(recorded, true)
	f.Add(verdict, true)
	f.Add([]byte("\ufeff\n"+`{"spdxVersion":"SPDX-2.3"}`), true)
	f.Add([]byte(digest+"  a\r\n"), true)
	f.Add([]byte("\x7fELF"), false)

	f.Fuzz(func(t *testing.T, content []byte, stated bool) {
		release := one(string(content))
		if !stated {
			release.listing[0].SHA256 = ""
		}

		got, err := shipped.Read(t.Context(), release, "acme", "widget", "v1.0.0")
		if err != nil || len(got.Unread) != 0 || len(got.Artifacts)+len(got.Documents) != 1 {
			t.Fatalf("Read = %+v, %v, want the one asset", got, err)
		}

		for _, a := range got.Artifacts {
			if a.SHA256 != chain.SHA256Hex(content) {
				t.Fatalf("artifact %+v, want the digest of %q", a, content)
			}
		}

		for _, d := range got.Documents {
			if !bytes.HasSuffix(content, d.Content) {
				t.Fatalf("document %q, want the end of %q", d.Content, content)
			}
		}
	})
}
