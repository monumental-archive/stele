// The adopter guide's policy over a release this organisation did not
// build.

package verifycmd

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/intoto"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/verify"
)

// listingForge serves one recorded listing. The bytes of the files were
// not recorded, so none of them opens as a document.
type listingForge struct {
	gh.Forge

	assets []gh.ReleaseAsset
}

// ReleaseAssets implements gh.AssetReader.
func (f listingForge) ReleaseAssets(context.Context, string, string, string) ([]gh.ReleaseAsset, error) {
	return f.assets, nil
}

// AssetHead implements gh.AssetReader.
func (listingForge) AssetHead(context.Context, string, string, string, string, int64) ([]byte, error) {
	return []byte("unrecorded"), nil
}

// TestTheGuidesPolicyVerifiesARecordedOutsideRelease: what
// docs/adoption.md tells one repository to commit verifies jdx/mise
// v2026.12.16, a release of a project that knows nothing of stele, over
// its recorded listing and provenance statement.
//
// The recorded forge opens no asset, so the release's two documents count
// as artifacts here, and how many files were not judged is not asserted.
func TestTheGuidesPolicyVerifiesARecordedOutsideRelease(t *testing.T) {
	t.Parallel()

	const (
		tag    = "v2026.12.16"
		commit = "03cab07e3ed0360829d851617d263547d9898008"
		signer = "https://github.com/jdx/mise/.github/workflows/release.yml@refs/tags/" + tag
	)

	outside := filepath.Join("..", "..", "verify", "testdata", "outside")

	type listing struct {
		Assets []struct {
			Name   string `json:"name"`
			Size   int64  `json:"size"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}

	release, err := jsonx.DecodeForeign[listing]([]byte(
		clitest.MustRead(t, filepath.Join(outside, "mise-"+tag+"-assets.json")),
	))
	if err != nil {
		t.Fatal(err)
	}

	var forge listingForge
	for _, a := range release.Assets {
		forge.assets = append(forge.assets, gh.ReleaseAsset{
			Name: a.Name, Size: a.Size, SHA256: strings.TrimPrefix(a.Digest, "sha256:"),
		})
	}

	provenance := &clitest.Prepared{
		Raw: []byte(`{"prepared": "provenance"}`), SAN: signer, Digests: map[string]bool{},
		Statement: []byte(clitest.MustRead(t, filepath.Join(outside, "mise-"+tag+"-provenance.json"))),
		Extensions: certificate.Extensions{
			BuildSignerDigest: commit, RunnerEnvironment: "github-hosted",
			SourceRepositoryURI: "https://github.com/jdx/mise", BuildConfigURI: signer,
		},
	}

	statement, err := intoto.Parse(provenance.Statement)
	if err != nil {
		t.Fatal(err)
	}

	store := clitest.MapStore{}

	for _, s := range statement.Subject {
		sum := s.Digest[intoto.AlgSHA256]
		provenance.Digests[sum] = true
		store[sum] = []verify.StoredBundle{{URI: "https://store.example/provenance", Bundle: provenance.Raw}}
	}

	e := scriptedVerify(t, clitest.TruthfulBV{
		Issuer: "https://token.actions.githubusercontent.com",
		ByRaw:  map[string]*clitest.Prepared{string(provenance.Raw): provenance},
	}, store)
	e.reads(forge)
	e.newPinTags = func(func(string, ...any)) (assert.TagResolver, func() error) {
		return fixedTags{sha: commit}, func() error { return nil }
	}

	policy := clitest.Fence(t, filepath.Join("..", "..", "..", "docs", "adoption.md"), "json policy-single")

	got := e.ran(t, []string{
		"verify", "release", "--json", "--policy", clitest.WritePolicy(t, policy),
		"--trusted-root", clitest.NewInputs(t).Root, "--repo", "jdx/mise", "--tag", tag,
	})
	if got.Code != command.ExitOK {
		t.Fatalf("%+v, want a pass", got)
	}

	doc := clitest.DecodeReport(t, got.Stdout)
	if factOf(doc, "coverage") != "listed" || factOf(doc, "subjects") != "declared" || *doc.Population.Size != 40 {
		t.Errorf("coverage %q, subjects %q over %d, want listed, declared over the 40 archives",
			factOf(doc, "coverage"), factOf(doc, "subjects"), *doc.Population.Size)
	}
}
