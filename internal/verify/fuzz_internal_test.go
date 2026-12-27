// Fuzz targets for the readers this package keeps to itself: each decodes
// a document another party wrote. A document that travels as base64 is
// also given to its reader as the statement inside, because no mutation
// of the outer bytes gets through the encoding.

package verify

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/dsse"
	"github.com/monumental-archive/stele/internal/intoto"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/placeholder/placeholdertest"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/provenance"
	"github.com/monumental-archive/stele/internal/testfile"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/vsa"
)

// accepting is a trust boundary that finds every signature good and
// reports the certificate and payload it holds, so a search reaches what
// is read once a signature has been checked.
type accepting struct {
	BundleVerifier
	Measurer

	verified *trust.Verified
}

func (a accepting) Attestation([]byte, trust.Identity, string) (*trust.Verified, error) {
	return a.verified, nil
}

func (a accepting) Blob([]byte, trust.Identity, string) (*trust.Verified, error) {
	return a.verified, nil
}

func (a accepting) MeasureBlob([]byte, string) (*trust.Verified, error) {
	return a.verified, nil
}

// signedAt is a boundary whose certificates name one signer commit.
func signedAt(commit string) accepting {
	return accepting{verified: &trust.Verified{Extensions: certificate.Extensions{BuildSignerDigest: commit}}}
}

const recordedVerdict = "testdata/source-verdicts/release.json"

// statementIn is the statement an envelope carries.
func statementIn(f *testing.F, env *chain.Envelope) []byte {
	f.Helper()

	statement, err := dsse.DecodeBase64(*env.Statement)
	if err != nil {
		f.Fatal(err)
	}

	return statement
}

// halfOf is the chain half carrying one statement.
func halfOf(statement []byte) *chain.Envelope {
	payloadType, encoded := chain.StatementType, base64.StdEncoding.EncodeToString(statement)

	return &chain.Envelope{PayloadType: &payloadType, Statement: &encoded, Bundle: []byte(`{}`)}
}

// recordedLink is one link of this repository's own ledger
// (../chain/testdata/SOURCE.md).
func recordedLink(f *testing.F) *chain.Note {
	f.Helper()

	link, _, err := chain.Read(testfile.Read(f, "../chain/testdata/note-1edb12c.json.published"))
	if err != nil {
		f.Fatal(err)
	}

	return link
}

// storeHeld is the statement of one predicate type among those the
// attestation store held for a release image
// (../cli/verifycmd/testdata/base-images/SOURCE.md).
func storeHeld(f *testing.F, predicateType string) []byte {
	f.Helper()

	bundles, err := jsonx.DecodeForeign[[]jsonx.Raw](testfile.Read(f,
		"../cli/verifycmd/testdata/base-images/monumental-archive/attestations/"+
			"ca2d60b355aeaf2837e96cdb5b7595cf09398260c864e08bcf39c91f79f76384.json"))
	if err != nil {
		f.Fatal(err)
	}

	for _, b := range *bundles {
		payload, err := trust.PeekStatement(b)
		if err != nil {
			f.Fatal(err)
		}

		stmt, err := intoto.Parse(payload)
		if err != nil {
			f.Fatal(err)
		}

		if *stmt.PredicateType == predicateType {
			return payload
		}
	}

	f.Fatalf("the recording holds no %s", predicateType)

	return nil
}

// FuzzOpenSourceVerdict reads a downloaded envelope, before any signature
// over it is checked.
func FuzzOpenSourceVerdict(f *testing.F) {
	const pin = "a787f6777350b464c76dc461540128bce69ca618"

	f.Add(testfile.Read(f, recordedVerdict), pin, pin)

	f.Fuzz(func(_ *testing.T, envelope []byte, pin, signer string) {
		if _, err := openSourceVerdict(Coords{}, verdictRoot{pin: pin}, envelope, signedAt(signer)); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

// FuzzSourceVSA reads the statement inside that envelope: its subject, its
// predicate, and its levels against those of the link it names.
func FuzzSourceVSA(f *testing.F) {
	const commit = "13e5668cc18a5dae03447c2d7ff6cab15795eaf5"

	env, err := jsonx.DecodeBytes[chain.Envelope](testfile.Read(f, recordedVerdict))
	if err != nil {
		f.Fatal(err)
	}

	ledger := "git+https://github.com/monumental-archive/release-lab@refs/notes/commits#" + commit
	halves := []Ref{
		{URI: ledger + "/provenance", SHA256: "ff1f2840764d5e89ab953b1f2b984e9f6410e001161269d8c67e1ba381f73973"},
		{URI: ledger + "/vsa", SHA256: "81abae2b4fd4e247d16639b5a318793b0fb7d93fb3f76b4b6cdf80f901149ee8"},
	}

	f.Add(statementIn(f, env), "monumental-archive", "release-lab", "v0.29.3", commit,
		"a787f6777350b464c76dc461540128bce69ca618",
		"monumental-archive/.github/.github/workflows/verify-release.yml", "git+https://github.com/{owner}/{repo}",
		"SLSA_SOURCE_LEVEL_3 ORG_SOURCE_HISTORY_PROTECTED ORG_SOURCE_SIGNED ORG_SOURCE_GATED"+
			" ORG_SOURCE_REVIEWED_THREADS ORG_SOURCE_TAG_IMMUTABLE ORG_SOURCE_RELEASE_TAG_MINTED ORG_SOURCE_DCO"+
			" ORG_SOURCE_CAPABILITY_BOUNDARY")

	f.Fuzz(func(t *testing.T, statement []byte, owner, repo, tag, commit, pin, verifier, resource, held string) {
		workflow, uri, issuer := placeholdertest.Repository(t, verifier), placeholdertest.Repository(t, resource), ""
		p := &policy.Policy{
			Issuer: &issuer,
			Trust:  &policy.Trust{Verdict: &policy.VerdictTrust{VerifierWorkflow: &workflow}},
			Source: &policy.Source{ResourceURI: &uri, ProtectedBranches: make([]policy.ProtectedBranch, 1)},
		}
		link := &TipFacts{revision: commit, vsaLevels: strings.Fields(held), halves: halves}
		walked := &ChainVerdict{verified: map[string]*TipFacts{commit: link}}
		chains := &ProtectedChains{p: p, walks: []branchWalk{{verdict: walked}}}

		envelope, err := SourceVerdictEnvelope(statement, []byte(`{}`))
		if err != nil {
			t.Fatal(err)
		}

		c := Coords{Owner: owner, Repo: repo, Tag: tag}
		if _, err := SourceVSA(
			t.Context(), p, c, Pins{Machinery: pin}, commit, chains, envelope, signedAt(pin),
		); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

// FuzzJudgeVSA reads a release verdict out of the attestation store.
func FuzzJudgeVSA(f *testing.F) {
	f.Add(storeHeld(f, vsa.PredicateType),
		"https://github.com/monumental-archive/.github/.github/workflows/verify-release.yml",
		"pkg:github/monumental-archive/release-lab@v0.28.4")

	f.Fuzz(func(_ *testing.T, payload []byte, verifier, resource string) {
		bv := accepting{verified: &trust.Verified{Payload: payload}}
		if _, err := judgeVSA(Subject{}, StoredBundle{}, verdictRoot{uri: verifier}, resource, bv); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}

// FuzzEnrichmentPredicate reads an enrichment claim and holds its names
// against a policy's.
func FuzzEnrichmentPredicate(f *testing.F) {
	const predicateType = "https://monumental-archive.github.io/attestations/build-enrichment/v2"

	f.Add(storeHeld(f, predicateType), predicateType, "toolbelt-lock mise.toml", "Cargo.lock", "Cargo.lock")

	f.Fuzz(func(_ *testing.T, payload []byte, predicateType, required, permitted, owed string) {
		pred, err := enrichmentPredicate(Subject{}, payload, predicateType)
		if err != nil {
			return // a refusal is an answer; only a panic is a finding
		}

		names := &policy.Enrichment{Required: strings.Fields(required), Permitted: strings.Fields(permitted)}
		if err := judgeNames(names, strings.Fields(owed), pred, Subject{}); err != nil {
			return
		}
	})
}

// FuzzCheckPredicate reads what a build says it was asked to do: the
// external parameters, the workflow object inside them, and the
// certificate's own URI for that workflow.
func FuzzCheckPredicate(f *testing.F) {
	stmt, err := intoto.Parse(storeHeld(f, provenance.PredicateType))
	if err != nil {
		f.Fatal(err)
	}

	const source = "https://github.com/monumental-archive/release-lab"

	f.Add([]byte(stmt.Predicate), "monumental-archive", "release-lab", "v0.28.4", source,
		"monumental-archive/signer/.github/workflows/sign.yml", "https://actions.github.io/buildtypes/workflow/v1",
		"workflow", source+"/.github/workflows/publish.yml@refs/tags/v0.28.4", "refs/tags/v0.28.4")

	f.Fuzz(func(t *testing.T, predicate []byte, owner, repo, tag, source, signer, buildType, keys, config, ref string) {
		pred, err := provenance.Parse(predicate)
		if err != nil {
			return // a refusal is an answer; only a panic is a finding
		}

		workflow := placeholdertest.Repository(t, signer)
		issuer := "https://token.actions.githubusercontent.com"
		pp := &provenancePass{
			p: &policy.Policy{
				Issuer: &issuer,
				Trust:  &policy.Trust{Provenance: &policy.ProvenanceTrust{SignerWorkflow: &workflow}},
				Build: &policy.Build{BuildTypes: map[string]policy.BuildType{
					buildType: {ExternalParameterKeys: strings.Fields(keys)},
				}},
			},
			c:       Coords{Owner: owner, Repo: repo, Tag: tag},
			srcRepo: source,
			signer:  workflow.For(owner, repo),
			refs:    []string{ref},
		}
		verified := &trust.Verified{Extensions: certificate.Extensions{BuildConfigURI: config}}

		if err := pp.checkPredicate(Subject{}, pred, pp.signerAt(ref), verified); err != nil {
			return
		}
	})
}

// FuzzJudgeLink reads the two statements of a chain link, each through the
// half that carries it.
func FuzzJudgeLink(f *testing.F) {
	link := recordedLink(f)

	f.Add(statementIn(f, link.Provenance), statementIn(f, link.VSA),
		"1edb12ca55f28e0fd242b016758dfb70c1f2afb9", "monumental-archive", "stele", "main",
		"https://monumental-archive.github.io/attestations/source-provenance/v3", "git+https://github.com/{owner}/{repo}",
		"https://github.com/monumental-archive/stele/.github/workflows/source-attest.yml@refs/heads/main")

	f.Fuzz(func(t *testing.T, prov, summary []byte, rev, owner, repo, branch, predicateType, resource, signer string) {
		uri, notes := placeholdertest.Repository(t, resource), "refs/notes/commits"
		w := &walker{
			p:      &policy.Policy{Source: &policy.Source{ProvenancePredicateType: &predicateType, ResourceURI: &uri}},
			repo:   Repository{Owner: owner, Name: repo},
			branch: &policy.ProtectedBranch{Name: &branch, NotesRef: &notes},
			bv:     accepting{},
		}
		link, id := &chain.Note{Provenance: halfOf(prov), VSA: halfOf(summary)}, trust.Identity{SAN: signer}

		stmt, err := w.verifyHalf(rev, "provenance", link.Provenance, id)
		if err != nil {
			return // a refusal is an answer; only a panic is a finding
		}

		if _, _, err := w.judgeLink(rev, link, stmt, id); err != nil {
			return
		}
	})
}

// FuzzMeasureLink reads the same two statements as a measurement does,
// which no policy tells what to expect.
func FuzzMeasureLink(f *testing.F) {
	link := recordedLink(f)

	f.Add(statementIn(f, link.Provenance), statementIn(f, link.VSA),
		"1edb12ca55f28e0fd242b016758dfb70c1f2afb9", "a signer")

	f.Fuzz(func(_ *testing.T, prov, summary []byte, rev, signer string) {
		link := &chain.Note{Provenance: halfOf(prov), VSA: halfOf(summary)}
		m := accepting{verified: &trust.Verified{SAN: signer}}

		if _, _, err := measureLink(rev, link, m, &Measured{}, map[string]bool{}); err != nil {
			return // a refusal is an answer; only a panic is a finding
		}
	})
}
