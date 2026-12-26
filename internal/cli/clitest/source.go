package clitest

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/claims"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// The one instant a source repository's statements are made at, and
// where they say the policy they were made under is read.
const (
	statedAt  = "2026-08-15T12:00:00Z"
	statedURI = "https://github.com/acme/canon/blob/x/slsa/policy.json"
)

// SourceRepo is acme/widget's git repository, whose main a test links as
// `stele emit chain` does, and the verifier that accepts what was signed
// for it.
type SourceRepo struct {
	*gittest.Repo

	BV TruthfulBV

	tb      testing.TB
	founded bool
}

// NewSourceRepo is that repository with no commit and no link.
func NewSourceRepo(tb testing.TB) *SourceRepo {
	tb.Helper()

	return &SourceRepo{Repo: gittest.New(tb), BV: TruthfulBV{
		Issuer: "https://token.actions.githubusercontent.com", ByRaw: map[string]*Prepared{},
	}, tb: tb}
}

// Link signs a link on a commit of main, under the source identity the
// policy document declares, and one on each commit its last link left
// without. The first link founds the chain at the commit it is on. Each
// records ORG_SOURCE_GATED, and the properties given beside it.
func (r *SourceRepo) Link(doc, rev string, properties ...string) {
	r.tb.Helper()

	what := "linking " + rev
	d, err := policyfile.Load([]byte(doc))
	r.requires(what, err)

	p := d.Verify()
	san := p.Source.Identity.For("acme", "widget")
	readAt := statedAt

	var controls []chain.Control
	for _, property := range append([]string{"ORG_SOURCE_GATED"}, properties...) {
		controls = append(controls, chain.Control{Property: &property, Evidence: jsonx.Raw(`[{"rule": "live"}]`)})
	}

	_, err = emit.ChainLinks(r.tb.Context(), p, &emit.ChainInputs{
		Owner: "acme", Repo: "widget", Ref: "refs/heads/main", Rev: rev, Genesis: !r.founded,
		WorkflowRef: strings.TrimPrefix(san, "https://github.com/"),
		ActorLogin:  "octocat", ActorID: "583231", MachineryRef: MachineryPin, PolicyURI: statedURI,
		Claims: &claims.Payload{
			RulesReadAt: &readAt, RulesetsUpdatedAt: &[]int64{},
			Controls: &controls,
		},
	}, r.git(what, p.Source), signer{bv: r.BV, san: san}, r.BV, time.Now, r.tb.Logf)
	r.requires(what, err)

	r.founded = true
}

// SourceVerdict is the envelope `stele emit source-vsa` publishes for a
// tag on a linked commit, under a policy document that names one verifier
// for every repository.
func (r *SourceRepo) SourceVerdict(doc, tag string) []byte {
	r.tb.Helper()

	what := "the source verdict of " + tag
	d, err := policyfile.Load([]byte(doc))
	r.requires(what, err)

	p, at := d.Verify(), verify.Coords{Owner: "acme", Repo: "widget", Tag: tag}
	commit := r.Git("rev-parse", tag+"^{commit}")
	chains := verify.NewProtectedChains(p, at.Repository(), r.git(what, p.Source), r.BV, r.tb.Logf)

	link, err := chains.Link(r.tb.Context(), commit)
	r.requires(what, err)

	verdict, err := verify.NewSourceVerdict(at, commit, commit, &trust.TagVerdict{}, link)
	r.requires(what, err)

	statement, err := verdict.Statement(p, at, statedURI, MachineryPin, statedAt)
	r.requires(what, err)

	//mutants:equivalent string_literal 70 "acme" "" the policy names one verifier for every repository
	//mutants:equivalent string_literal 78 "widget" "" the policy names one verifier for every repository
	san := "https://github.com/" + p.Trust.Verdict.VerifierWorkflow.For("acme", "widget") + "@" + MachineryPin

	envelope, err := verify.SourceVerdictEnvelope(
		statement, signer{bv: r.BV, san: san}.bundle(verify.SourceVerdictPAE(statement)),
	)
	//mutants:equivalent expression_removal 2 r.requires(what,\serr) <removed> a rendered statement always encodes
	r.requires(what, err)

	return envelope
}

// git is the repository as links are written to it, in the ledger the
// policy declares for main.
func (r *SourceRepo) git(what string, source *policy.Source) *ledgerGit {
	r.tb.Helper()

	clone, err := sourcechain.Open(r.tb.Context(), r.Dir)
	r.requires(what, err)

	main, err := source.Branch("refs/heads/main")
	r.requires(what, err)

	ledger, err := clone.Ledger(*main.NotesRef)
	//mutants:equivalent expression_removal 2 r.requires(what,\serr) <removed> a policy that loads qualifies its notes refs
	r.requires(what, err)

	return &ledgerGit{Clone: clone, ledger: ledger}
}

// requires ends the test where a step of what it asked for failed.
func (r *SourceRepo) requires(what string, err error) {
	r.tb.Helper()

	if err != nil {
		r.tb.Fatalf("%s: %v", what, err)
	}
}

// ledgerGit is a repository links are written to where it is: nothing is
// fetched and nothing pushed.
type ledgerGit struct {
	emit.GitLedger
	sourcechain.Clone

	ledger *gitrepo.Ledger
}

func (g *ledgerGit) Note(ctx context.Context, rev string) ([]byte, error) {
	return g.ledger.Note(ctx, rev)
}

func (g *ledgerGit) AddNote(ctx context.Context, rev string, note []byte) error {
	return g.ledger.AddNote(ctx, gitrepo.Author{Name: "t", Email: "t@example.com"}, rev, note)
}

func (*ledgerGit) CommitterIdent(context.Context) error { return nil }

// signer signs under one identity, for one verifier: a bundle is one it
// then accepts.
type signer struct {
	bv  TruthfulBV
	san string
}

func (signer) Check(context.Context) error { return nil }

func (s signer) Sign(_ context.Context, payload []byte) ([]byte, error) {
	return s.bundle(payload), nil
}

func (s signer) bundle(payload []byte) []byte {
	digest := chain.SHA256Hex(payload)
	raw := []byte(`{"signed":"` + digest + `"}`)

	s.bv.ByRaw[string(raw)] = &Prepared{
		Raw: raw, SAN: s.san, Digests: map[string]bool{digest: true},
		Extensions: certificate.Extensions{BuildSignerDigest: MachineryPin},
	}

	return raw
}
