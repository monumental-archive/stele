// The walk's forge budget (stele#574): one release's evidence is read
// from the forge once, however many legs need it. The deep half runs
// the real verify engine here, because the repeated reads this guards
// against were the engine's as much as the walk's.

package assert_test

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/dsse"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/provenance"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

const (
	deepDecisionType = "https://acme.example/attestations/release-decision/v1"
	deepBuildType    = "https://actions.github.io/buildtypes/workflow/v1"
	deepSourceRev    = "9999999999999999999999999999999999999999"

	deepVerifyPolicyJSON = `{
  "schema": 10,
  "issuer": "https://token.example.com",
  "trust": {
    "provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"},
    "verdict": {"verifierWorkflow": "acme/canon/.github/workflows/verify-release.yml"},
    "decision": {
      "signerWorkflow": "acme/canon/.github/workflows/publish.yml",
      "predicateType": "` + deepDecisionType + `",
      "requiredConclusion": "OPEN"
    }
  },
  "build": {
    "buildTypes": {"` + deepBuildType + `": {"externalParameterKeys": ["workflow"]}},
    "resourceUri": "pkg:github/{owner}/{repo}@v{version}",
    "sourceRepository": "https://github.com/{owner}/{repo}",
    "targetLevel": "SLSA_BUILD_LEVEL_3",
    "runnerEnvironments": ["github-hosted"]
  }
}`
)

// acceptingBV reads the fixture's DSSE payloads and vouches for each
// one under whatever identity was asked for, at that identity's pin:
// the count of reads is under test, never the cryptography.
type acceptingBV struct{}

func (acceptingBV) Peek(bundleJSON []byte) ([]byte, error) {
	type bundle struct {
		DSSEEnvelope struct {
			Payload string `json:"payload"`
		} `json:"dsseEnvelope"`
	}

	b, err := jsonx.DecodeForeign[bundle](bundleJSON)
	if err != nil {
		return nil, err
	}

	return dsse.DecodeBase64(b.DSSEEnvelope.Payload)
}

func (bv acceptingBV) Attestation(bundleJSON []byte, id trust.Identity, _ string) (*trust.Verified, error) {
	payload, err := bv.Peek(bundleJSON)
	if err != nil {
		return nil, err
	}

	_, pin, _ := strings.Cut(id.SAN, "@")

	return &trust.Verified{Payload: payload, Extensions: certificate.Extensions{
		BuildSignerDigest:   pin,
		RunnerEnvironment:   "github-hosted",
		SourceRepositoryURI: "https://github.com/acme/widget",
		BuildConfigURI:      "https://github.com/acme/widget/.github/workflows/publish.yml@refs/tags/v1.0.0",
	}}, nil
}

func (acceptingBV) Blob([]byte, trust.Identity, string) (*trust.Verified, error) {
	return nil, errors.New("this release carries no blob signature")
}

func (acceptingBV) LoggedAt(*trust.Verified) (time.Time, error) {
	return time.Time{}, errors.New("this release asks no log time")
}

// engineDeep is the deep seam filled with the real verify engine. The
// source verdict is the one half left scripted: it is read from git.
type engineDeep struct {
	fakeDeep

	vp *policy.Policy
}

func (d *engineDeep) Release(
	ctx context.Context, c verify.Coords, subjects []verify.Subject, sboms verify.SBOMs, pins verify.Pins,
	store *verify.StoreView, _ bool,
) error {
	_, err := verify.Release(ctx, d.vp, c, subjects, sboms, pins, store, acceptingBV{}, func(string, ...any) {})

	return err
}

func (d *engineDeep) VSA(
	ctx context.Context, c verify.Coords, subjects []verify.Subject, pins verify.Pins,
	store *verify.StoreView, demand *verify.EnrichmentDemand,
) error {
	_, err := verify.VSA(ctx, d.vp, c, subjects, pins, store, acceptingBV{}, func(string, ...any) {}, demand)

	return err
}

// signedLine is one bundle line whose statement carries the predicate.
func signedLine(subjects, predicateType, predicate string) string {
	stmt := `{"_type": "https://in-toto.io/Statement/v1", "subject": [` + subjects + `],` +
		`"predicateType": "` + predicateType + `", "predicate": ` + predicate + `}`

	return `{"dsseEnvelope": {"payload": "` + base64.StdEncoding.EncodeToString([]byte(stmt)) + `"}}`
}

// engineForge is deepForge's release with evidence the real engine
// accepts, in the shape that reads the most: its manifest predates
// registry subjects, so the SBOM its provenance attests is a release
// subject as well as the decision's candidate, and it owes a source
// verdict, whose pins are the release's own.
func engineForge() *fakeForge {
	const (
		artifact = `{"name": "widget-v1.0.0.tar.gz", "digest": {"sha256": "` + subjectDigest + `"}}`
		sbom     = `{"name": "app.spdx.json", "digest": {"sha256": "` + documentBytes + `"}}`
	)

	prov := signedLine(artifact+", "+sbom, provenance.PredicateType, `{
      "buildDefinition": {
        "buildType": "`+deepBuildType+`",
        "externalParameters": {"workflow": {"repository": "https://github.com/acme/widget",
          "ref": "refs/tags/v1.0.0", "path": ".github/workflows/publish.yml"}},
        "resolvedDependencies": [{"uri": "git+https://github.com/acme/widget@refs/tags/v1.0.0",
          "digest": {"gitCommit": "`+deepSourceRev+`"}}]
      },
      "runDetails": {"builder": {"id": "https://github.com/acme/signer/.github/workflows/sign.yml@`+signerPin40+`"}}
    }`)
	decision := signedLine(sbom, deepDecisionType, `{"tag": "v1.0.0", "conclusion": "OPEN"}`)
	verdict := signedLine(artifact+", "+sbom, vsaType, `{
      "verifier": {"id": "https://github.com/acme/canon/.github/workflows/verify-release.yml"},
      "timeVerified": "2026-08-01T00:00:00Z", "resourceUri": "pkg:github/acme/widget@v1.0.0",
      "policy": {"uri": "https://github.com/acme/canon/tree/v1.0.0"},
      "verificationResult": "PASSED", "verifiedLevels": ["SLSA_BUILD_LEVEL_3"], "slsaVersion": "1.2"
    }`)

	f := withSourceVerdict(deepForge())
	f.assetBytes["widget@v1.0.0"]["evidence-manifest.json"] = manifestAt(4, theInventory(),
		manifestEntryPinned("widget-v1.0.0.tar.gz", "build-subject", "oci-image", "linux-amd64", subjectDigest))
	f.assetBytes["widget@v1.0.0"][imageBundle] = prov
	f.store = map[string][]string{
		subjectDigest: {prov, verdict},
		documentBytes: {prov, decision, verdict},
	}

	return f
}

// TestEvidenceReadsTheForgeOncePerRelease: the presence leg, the
// engine's three passes and the source verdict need the same answers,
// and the forge gives each one once.
func TestEvidenceReadsTheForgeOncePerRelease(t *testing.T) {
	t.Parallel()

	loaded, err := policyfile.Load([]byte(deepVerifyPolicyJSON))
	if err != nil {
		t.Fatal(err)
	}

	vp := loaded.Verify()

	f := engineForge()
	pol := mustPolicy(t, strings.Replace(sourcePolicyJSON("1.70.0", `{"widget": "v0.1.0"}`),
		`"storeVsaFromVersion"`, `"manifestSchemaFromVersion": "10.0.0", "storeVsaFromVersion"`, 1))

	full, err := assert.NewFullDepth(&engineDeep{vp: vp}, f,
		*vp.Trust.Verdict.VerifierWorkflow, *vp.Trust.Provenance.SignerWorkflow)
	if err != nil {
		t.Fatal(err)
	}

	rep, err := assert.Evidence(t.Context(), pol, orgPop(t, f, nil), f, manifestContract(pol), &fakeAttestor{},
		report.NewJournal(), nil, full, func(string, ...any) {})
	if err != nil {
		t.Fatalf("Evidence = %v", err)
	}

	// A release that stopped early would read little and prove nothing.
	if rep.Verdict() != report.VerdictPass {
		t.Fatalf("verdict = %s, findings: %+v", rep.Verdict(), rep.Findings())
	}

	for _, read := range []struct {
		what  string
		count int
	}{
		{"the asset listing", reads(f.listReads, "widget@v1.0.0")},
		{"the artifact's attestations", reads(f.storeReads, subjectDigest)},
		{"the SBOM's attestations", reads(f.storeReads, documentBytes)},
		{"the class bundle", reads(f.assetReads, "widget@v1.0.0/"+imageBundle)},
		{"the publish workflow at the tag", reads(f.fileReads, "widget:v1.0.0:.github/workflows/publish.yml")},
		{
			"the machinery workflow at its pin",
			reads(f.fileReads, "canon:"+machineryPin40+":.github/workflows/publish.yml"),
		},
	} {
		if read.count != 1 {
			t.Errorf("%s: read %d times, want once", read.what, read.count)
		}
	}
}

// TestWorkflowContractReadsTheStubOnce: where the publish workflow is
// the contract, the contract and the pins are read from one file at the
// tag, and the forge gives it once.
func TestWorkflowContractReadsTheStubOnce(t *testing.T) {
	t.Parallel()

	const stub = "widget:v1.0.0:.github/workflows/publish.yml"

	f := deepForge()
	noManifest(f)
	f.files[stub] += "    with:\n      classes: oci-image\n"

	pol, deep := loadTestPolicy(t), &fakeDeep{}

	rep := runDeepDemandSource(t, f, deep, pol, assert.WorkflowSource{Policy: pol.Evidence}).rep
	if rep.Verdict() != report.VerdictPass || len(deep.releasePins) != 1 {
		t.Fatalf("verdict = %s, %d releases re-verified, want the one, findings: %+v",
			rep.Verdict(), len(deep.releasePins), rep.Findings())
	}

	if got := reads(f.fileReads, stub); got != 1 {
		t.Errorf("the publish workflow at the tag: read %d times, want once", got)
	}
}

// TestMachineryWorkflowIsReadOncePerPin: a file at a commit cannot
// change, so two releases whose stubs pin one machinery commit cost one
// read of its workflow.
func TestMachineryWorkflowIsReadOncePerPin(t *testing.T) {
	t.Parallel()

	f := deepForge()
	f.tags["widget"] = []string{"v1.0.0", "v1.1.0"}
	f.assets["widget@v1.1.0"] = f.assets["widget@v1.0.0"]
	f.assetBytes["widget@v1.1.0"] = f.assetBytes["widget@v1.0.0"]
	f.files["widget:v1.1.0:.github/workflows/publish.yml"] = f.files["widget:v1.0.0:.github/workflows/publish.yml"]

	deep := &fakeDeep{}
	if rep := runDeepWalk(t, f, deep); rep.Verdict() != report.VerdictPass || len(deep.releasePins) != 2 {
		t.Fatalf("verdict = %s, %d releases re-verified, want both, findings: %+v",
			rep.Verdict(), len(deep.releasePins), rep.Findings())
	}

	if got := reads(f.fileReads, "canon:"+machineryPin40+":.github/workflows/publish.yml"); got != 1 {
		t.Errorf("the machinery workflow at its pin: read %d times, want once", got)
	}
}

// TestEvidenceDownloadsNoBundleUnasked: a release that predates store
// verdicts has no presence question about its bundles' contents, so at
// presence depth they are never downloaded.
func TestEvidenceDownloadsNoBundleUnasked(t *testing.T) {
	t.Parallel()

	f := completeRelease()
	f.assetBytes["widget@v1.0.0"]["evidence-manifest.json"] = manifestAsset([]string{"oci-image"}, false)

	if rep := runEvidence(t, f, nil); rep.Verdict() != report.VerdictPass {
		t.Fatalf("verdict = %s, findings: %+v", rep.Verdict(), rep.Findings())
	}

	if got := reads(f.assetReads, "widget@v1.0.0/"+imageBundle); got != 0 {
		t.Errorf("the class bundle was downloaded %d times, want never", got)
	}
}
