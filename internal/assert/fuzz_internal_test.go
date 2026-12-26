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
// the same bytes, and which holds no file where there are none; any read
// it does not have panics on the nil interface it embeds.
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
	return a.content, len(a.content) > 0, nil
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

// approving is an attestor that finds every attestation it is asked for,
// or none.
type approving bool

func (a approving) Verify(context.Context, string, string, string, []Candidate, string) error {
	if !a {
		return errNoAttestation
	}

	return nil
}

// fuzzWalk is an evidence walk over a forge that answers with content and
// a store that holds every attestation asked for, or none.
func fuzzWalk(content []byte, attested bool) *evidenceWalk {
	return &evidenceWalk{
		org: "acme", forge: answering{content: content}, attestor: approving(attested),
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
		if _, err := fuzzWalk(nil, false).storeHasVSA(t.Context(), fuzzRelease(bundle), "aa"); err != nil {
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

// FuzzImageFacts takes the image a caller names, the facts it hands over,
// and what the registry serves.
func FuzzImageFacts(f *testing.F) {
	const (
		image  = "ghcr.io/monumental-archive/monumental-archive-db"
		digest = "sha256:8fd73f31851b7f982946c5df603c799d75fa96ab88e7fe4018c26ff596664378"
	)

	index := testfile.Read(f, "../cli/levelcmd/testdata/monumental-archive-db-latest/index.json")

	doc, err := jsonx.DecodeForeign[indexDoc](index)
	if err != nil {
		f.Fatal(err)
	}

	facts, err := jsonx.Marshal(doc.Annotations)
	if err != nil {
		f.Fatal(err)
	}

	f.Add(image, digest, []byte(facts), index)
	f.Add(image, digest, []byte(`{}`), []byte(`{}`))

	f.Fuzz(func(t *testing.T, image, digest string, facts, served []byte) {
		if _, err := ImageFacts(t.Context(), image, digest, facts, answering{content: served}, report.NewJournal(),
			func(string, ...any) {}); err != nil {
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
		if _, err := fuzzWalk(called, false).signerPins(t.Context(), stub, stubUses, pattern); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

func FuzzPinFileScope(f *testing.F) {
	pins := testfile.Read(f, "testdata/pins/pgrx-base-images.toml.txt")

	f.Add(pins, true)
	f.Add(pins, false)

	f.Fuzz(func(t *testing.T, content []byte, attested bool) {
		name, file, repo := "pgrx-bases", "docker/pgrx-base-images.toml", ".github"
		identity, predicate := "https://example.com/attest.yml@refs/heads/main", "https://example.com/approval/v1"

		scope := &BaseImageScope{
			Name: &name, PinFile: &file, AttestorRepo: &repo, AttestorIdentity: &identity, PredicateType: &predicate,
		}

		if err := fuzzWalk(nil, attested).pinFileScope(t.Context(), scope, content); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

// FuzzPrefixScope takes the build file, whether the store attests its
// bases, and what a policy reads them by: which are the scope's, the
// mechanism that approves them, and the pattern and template each one's
// identity, or the ref that produced it, is derived by.
func FuzzPrefixScope(f *testing.F) {
	file := testfile.Read(f, "testdata/pins/fulcio.Dockerfile.txt")

	for _, attested := range []bool{true, false} {
		f.Add(file, attested, "gcr.io/distroless/", false,
			`^gcr\.io/distroless/(?P<repo>[a-z0-9-]+):(?P<tag>[a-z]+)@sha256:[0-9a-f]{64}$`,
			"https://github.com/distroless/${repo}/.github/workflows/publish.yml@refs/tags/${tag}")
		f.Add(file, attested, "gcr.io/distroless/", true, `^(?P<tag>[a-z]+)$`, "refs/tags/${tag}")
	}

	f.Fuzz(func(t *testing.T, content []byte, attested bool, prefix string, shared bool, pattern, template string) {
		name, file, mechanism := "upstream-bases", "Dockerfile", MechanismProvenanceVerified
		predicate, runner := "https://slsa.dev/provenance/v1", "github-hosted"
		signer := "acme/signer/.github/workflows/sign.yml"

		if shared {
			mechanism = MechanismSharedSigner
		}

		scope := &BaseImageScope{
			Name: &name, Mechanism: &mechanism, FromFile: &file, RegistryPrefix: &prefix, PredicateType: &predicate,
			PinPattern: &pattern, Identity: &template,
			SignerWorkflow: &signer, RunnerEnvironment: &runner, Refs: []RefRule{{Tag: &pattern, Ref: &template}},
		}

		if err := fuzzWalk(content, attested).prefixScope(t.Context(), scope, "widget"); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
