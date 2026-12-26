// Fuzz targets for the assert verb's readers of what somebody else wrote
// (#38, #510): a release's assets, a store's bundles, a registry's index,
// a build leg's plan, and the files of a repository that pin what it
// uses. The seeds are real artifacts, never an invented shape; the class
// requests are the ones the package's own tests make. The debt file's
// target is internal/report's, with the parser (#147), and the policy's
// is internal/policyfile's, with the loader.

package assert

import (
	"context"
	"testing"

	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/oci"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/testfile"
	"github.com/monumental-archive/stele/internal/vsa"
)

// The recorded files more than one target starts from.
const (
	recordedBundle = "testdata/bundle-line-seed.jsonl"
	recordedStub   = "testdata/pins/publish.yml.txt"
)

// answering is a forge and a registry whose every read is answered with
// the same bytes; any read it does not have panics on the nil interface
// it embeds.
type answering struct {
	gh.Forge
	oci.Reader

	content []byte
}

func (a answering) Asset(context.Context, string, string, string, string) ([]byte, error) {
	return a.content, nil
}

//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (a answering) FileAt(context.Context, string, string, string, string) ([]byte, bool, error) {
	return a.content, true, nil
}

func (a answering) Attestations(context.Context, string, string, string) ([]jsonx.Raw, error) {
	return []jsonx.Raw{a.content}, nil
}

func (a answering) Index(context.Context, string, string) ([]byte, error) { return a.content, nil }

// ConfigLabels answers with the annotations of the same document: an
// image that conforms labels each platform as it annotates its index.
func (a answering) ConfigLabels(context.Context, string, string) (map[string]string, error) {
	doc, err := jsonx.DecodeForeign[indexDoc](a.content)
	if err != nil {
		return nil, err
	}

	return doc.Annotations, nil
}

// approving is an attestor that finds every attestation it is asked for.
type approving struct{}

func (approving) Verify(context.Context, string, string, string, []Candidate, string) error {
	return nil
}

// fuzzWalk is an evidence walk over a forge that answers with content.
func fuzzWalk(content []byte) *evidenceWalk {
	return &evidenceWalk{
		org: "acme", forge: answering{content: content}, attestor: approving{},
		j: report.NewJournal(), log: func(string, ...any) {},
	}
}

// fuzzRelease is a release whose every asset and attestation is content.
func fuzzRelease(content []byte) *ReleaseView {
	return NewReleaseView(answering{content: content}, "acme", "widget", "v1.0.0")
}

func FuzzSubjectDigests(f *testing.F) {
	f.Add(testfile.Read(f, recordedBundle))
	f.Add([]byte(`{"dsseEnvelope": {"payload": "e30="}}`))
	f.Add([]byte("\n\n"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		if _, err := subjectDigests(data); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzStoreHasVSA(f *testing.F) {
	f.Add(testfile.Read(f, recordedBundle))
	f.Add([]byte(`{"dsseEnvelope": {"payload": "e30="}}`))

	f.Fuzz(func(t *testing.T, bundle []byte) {
		if _, err := fuzzWalk(nil).storeHasVSA(t.Context(), fuzzRelease(bundle), "aa"); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzPredicateMatches(f *testing.F) {
	f.Add(testfile.Read(f, "../cli/levelcmd/testdata/monumental-archive-db-latest/index.provenance.json"),
		"https://slsa.dev/provenance/v1")
	f.Add([]byte(`{}`), vsa.PredicateType)

	f.Fuzz(func(_ *testing.T, payload []byte, predicateType string) {
		if err := predicateMatches(payload, predicateType); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzChecksumPins(f *testing.F) {
	f.Add(testfile.Read(f, "../cli/levelcmd/testdata/iiif-server-0.2.4/checksums.txt"))

	f.Fuzz(func(t *testing.T, manifest []byte) {
		asset := "checksums.txt"

		if _, err := (&EvidencePolicy{Checksums: &asset}).checksumPins(t.Context(), fuzzRelease(manifest)); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

// FuzzImageFacts takes the two documents the judgment compares: the facts
// a caller hands it, and what the registry serves.
func FuzzImageFacts(f *testing.F) {
	index := testfile.Read(f, "../cli/levelcmd/testdata/monumental-archive-db-latest/index.json")

	doc, err := jsonx.DecodeForeign[indexDoc](index)
	if err != nil {
		f.Fatal(err)
	}

	facts, err := jsonx.Marshal(doc.Annotations)
	if err != nil {
		f.Fatal(err)
	}

	f.Add([]byte(facts), index)
	f.Add([]byte(`{}`), []byte(`{}`))

	f.Fuzz(func(t *testing.T, facts, served []byte) {
		const digest = "sha256:8fd73f31851b7f982946c5df603c799d75fa96ab88e7fe4018c26ff596664378"

		if _, err := ImageFacts(t.Context(), "ghcr.io/monumental-archive/monumental-archive-db", digest, facts,
			answering{content: served}, report.NewJournal(), func(string, ...any) {}); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzParsePlans(f *testing.F) {
	for _, plan := range testfile.Glob(f,
		"../cli/derivecmd/testdata/inventories/release-lab-0.28.5-run-44207771973/plans/*/plan.json.golden") {
		f.Add(plan)
	}

	f.Fuzz(func(_ *testing.T, plan []byte) {
		parsePlans(report.NewJournal(), []PlanFile{{Name: "plan.json", Content: plan}}) // a finding is its refusal
	})
}

func FuzzParseClassRequest(f *testing.F) {
	for _, csv := range []string{
		"rust-crate",
		"rust-binary, oci-image, pgrx-extension, source-archive",
		"go-binary,go-binary",
		"",
		"  ",
		"go-binary,,rust-crate",
		"go-binary,",
		"go binary",
	} {
		f.Add(csv)
	}

	f.Fuzz(func(_ *testing.T, csv string) {
		if _, err := ParseClassRequest(csv); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzStubCall(f *testing.F) {
	f.Add(testfile.Read(f, recordedStub), "monumental-archive/.github/")

	f.Fuzz(func(_ *testing.T, stub []byte, stubUses string) {
		if _, err := stubCall(stub, stubUses, "the publish stub"); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

// FuzzSignerPins takes the stub, the workflow it calls, and the two
// strings a policy reads them by.
func FuzzSignerPins(f *testing.F) {
	f.Add(
		testfile.Read(f, recordedStub),
		testfile.Read(f, "testdata/signer-certificates/contents/ebce3d46ea3130824b827cbbe383e16dfc64b17c/publish.yml.txt"),
		"monumental-archive/.github/", `monumental-archive/signer/.github/workflows/sign\.yml@([0-9a-f]{40})`,
	)

	f.Fuzz(func(t *testing.T, stub, called []byte, stubUses, pattern string) {
		if _, err := fuzzWalk(called).signerPins(t.Context(), stub, stubUses, pattern); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzPinFileScope(f *testing.F) {
	f.Add(testfile.Read(f, "testdata/pins/pgrx-base-images.toml.txt"))

	f.Fuzz(func(t *testing.T, content []byte) {
		name, file, repo := "pgrx-bases", "docker/pgrx-base-images.toml", ".github"
		identity, predicate := "https://example.com/attest.yml@refs/heads/main", "https://example.com/approval/v1"

		scope := &BaseImageScope{
			Name: &name, PinFile: &file, AttestorRepo: &repo, AttestorIdentity: &identity, PredicateType: &predicate,
		}

		if err := fuzzWalk(nil).pinFileScope(t.Context(), scope, content); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

// FuzzPrefixScope takes the build file and what a policy reads its bases
// by: which of them are the scope's, and the identity each one implies.
func FuzzPrefixScope(f *testing.F) {
	f.Add(
		testfile.Read(f, "testdata/pins/fulcio.Dockerfile.txt"), "gcr.io/distroless/",
		`^gcr\.io/distroless/(?P<repo>[a-z0-9-]+):(?P<tag>[a-z]+)@sha256:[0-9a-f]{64}$`,
		"https://github.com/distroless/${repo}/.github/workflows/publish.yml@refs/tags/${tag}",
	)

	f.Fuzz(func(t *testing.T, content []byte, prefix, pattern, identity string) {
		name, file, mechanism := "upstream-bases", "Dockerfile", MechanismProvenanceVerified
		predicate := "https://slsa.dev/provenance/v1"

		scope := &BaseImageScope{
			Name: &name, Mechanism: &mechanism, FromFile: &file, RegistryPrefix: &prefix,
			PinPattern: &pattern, Identity: &identity, PredicateType: &predicate,
		}

		if err := fuzzWalk(content).prefixScope(t.Context(), scope, "widget"); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
