package clitest

import (
	"context"
	_ "embed"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// What the release world's bundles state: its tag, and the commit it was
// built from.
const (
	ReleaseTag = "v1.2.3"
	ReleaseRev = "cccccccccccccccccccccccccccccccccccccccc"
)

// The commits the release world's two signers are pinned at, which a run
// over it names.
const (
	SignerPin    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	MachineryPin = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// Prepared is one stored bundle and what verifying it yields: the
// identity it was signed under, the digests it covers, and the
// certificate facts the policy reads.
type Prepared struct {
	Raw        []byte
	SAN        string
	Digests    map[string]bool
	Statement  []byte
	Extensions certificate.Extensions
}

// TruthfulBV verifies a prepared bundle the way the real boundary does
// (the identity exact, the digest covered, the payload from the signed
// bytes) and refuses anything it was not handed.
type TruthfulBV struct {
	ByRaw  map[string]*Prepared
	Issuer string
}

// Attestation implements verify.BundleVerifier.
func (b TruthfulBV) Attestation(raw []byte, id trust.Identity, sha256Hex string) (*trust.Verified, error) {
	p, err := b.find(raw)
	if err != nil {
		return nil, err
	}

	switch {
	case id.SAN != p.SAN || id.Issuer != b.Issuer:
		return nil, errors.New("the bundle was not signed under that identity")
	case !p.Digests[sha256Hex]:
		return nil, errors.New("the bundle covers no such digest")
	}

	return &trust.Verified{Payload: p.Statement, SAN: p.SAN, Extensions: p.Extensions}, nil
}

// LoggedAt reads the verification's own observations; this fake
// scripts none, so a dated rule finds no logged instant.
func (TruthfulBV) LoggedAt(v *trust.Verified) (time.Time, error) { return v.LoggedAt() }

// Blob implements verify.BundleVerifier.
func (b TruthfulBV) Blob(raw []byte, id trust.Identity, sha256Hex string) (*trust.Verified, error) {
	v, err := b.Attestation(raw, id, sha256Hex)
	if err != nil {
		return nil, err
	}

	v.Payload = nil

	return v, nil
}

// Peek implements verify.BundleVerifier.
func (b TruthfulBV) Peek(raw []byte) ([]byte, error) {
	p, err := b.find(raw)
	if err != nil {
		return nil, err
	}

	return p.Statement, nil
}

func (b TruthfulBV) find(raw []byte) (*Prepared, error) {
	p, ok := b.ByRaw[string(raw)]
	if !ok {
		return nil, errors.New("no such bundle in this world")
	}

	return p, nil
}

// MapStore serves the prepared bundles by subject digest.
type MapStore map[string][]verify.StoredBundle

// Bundles implements verify.Store.
func (m MapStore) Bundles(_ context.Context, _, sha256Hex string) ([]verify.StoredBundle, error) {
	return m[sha256Hex], nil
}

// ReleaseWorld is one release of acme/widget that verifies under Policy:
// the store that holds its attestations and the verifier that agrees
// with it.
type ReleaseWorld struct {
	AppSHA, SBOMSHA string
	BV              TruthfulBV
	Store           MapStore
}

// releaseBundles is each bundle of the release world, with its pins, its
// digests, its tag and its commit left as names.
//
//go:embed release-bundles.json
var releaseBundles string

// statedBundle is one bundle of that document.
type statedBundle struct {
	SAN            string    `json:"san"`
	BuildConfigURI string    `json:"buildConfigURI"`
	Statement      jsonx.Raw `json:"statement"`
}

// NewReleaseWorld builds that release: two subjects covered by one
// provenance attestation, and a release decision over the SBOM.
func NewReleaseWorld(tb testing.TB) *ReleaseWorld {
	tb.Helper()

	app, sbom := chain.SHA256Hex([]byte("app bytes")), chain.SHA256Hex([]byte("sbom bytes"))

	stated, err := jsonx.DecodeBytes[struct {
		Provenance statedBundle `json:"provenance"`
		Decision   statedBundle `json:"decision"`
	}]([]byte(strings.NewReplacer(
		"APP_SHA", app, "SBOM_SHA", sbom, "SIGNER", SignerPin, "MACHINERY", MachineryPin,
		"REVISION", ReleaseRev, "TAG", ReleaseTag,
	).Replace(releaseBundles)))
	if err != nil {
		tb.Fatalf("the release world's bundles: %v", err)
	}

	prov := &Prepared{
		Raw:       []byte(`{"prepared": "provenance"}`),
		SAN:       stated.Provenance.SAN,
		Digests:   map[string]bool{app: true, sbom: true},
		Statement: stated.Provenance.Statement,
		Extensions: certificate.Extensions{
			BuildSignerDigest:   SignerPin,
			RunnerEnvironment:   "github-hosted",
			SourceRepositoryURI: "https://github.com/acme/widget",
			BuildConfigURI:      stated.Provenance.BuildConfigURI,
		},
	}

	dec := &Prepared{
		Raw:        []byte(`{"prepared": "decision"}`),
		SAN:        stated.Decision.SAN,
		Digests:    map[string]bool{sbom: true},
		Statement:  stated.Decision.Statement,
		Extensions: certificate.Extensions{BuildSignerDigest: MachineryPin},
	}

	return &ReleaseWorld{
		AppSHA:  app,
		SBOMSHA: sbom,
		BV: TruthfulBV{
			Issuer: "https://token.actions.githubusercontent.com",
			ByRaw:  map[string]*Prepared{string(prov.Raw): prov, string(dec.Raw): dec},
		},
		Store: MapStore{
			app: {{URI: "https://store.example/prov", Bundle: jsonx.Raw(prov.Raw)}},
			sbom: {
				{URI: "https://store.example/prov", Bundle: jsonx.Raw(prov.Raw)},
				{URI: "https://store.example/dec", Bundle: jsonx.Raw(dec.Raw)},
			},
		},
	}
}

// Manifests is where the subject and the SBOM manifest were written.
type Manifests struct {
	Subjects, SBOMs string
}

// Manifests writes the two sha256sum manifests of the release.
func (w *ReleaseWorld) Manifests(tb testing.TB) Manifests {
	tb.Helper()

	dir := tb.TempDir()
	sbom := w.SBOMSHA + "  app.spdx.json\n"

	WriteTree(tb, dir, map[string]string{
		"subjects.sha256": w.AppSHA + "  app.tar.gz\n" + sbom, "sboms.sha256": sbom,
	})

	return Manifests{Subjects: filepath.Join(dir, "subjects.sha256"), SBOMs: filepath.Join(dir, "sboms.sha256")}
}
