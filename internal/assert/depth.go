// The full-depth leg (#4): the same evidence walk with every covered
// release re-verified through the verify engine — corpus
// re-verification as a flag on the walk, never a second walk. The
// engine is the verify verb's own (single-engine law); this file only
// derives its inputs and maps refusals into the report taxonomy.
//
// Pins are derived per release from the consuming tree, never policy
// literals: a foreign repository reaches the machinery repo through the
// commit-pinned uses: on its own publish workflow at the tag, and the
// machinery repo's releases run their verifier at the tag itself. The
// signer pin is read from the machinery publish workflow at that pin —
// the two-hop resolution a stranger performs.
//
// That derivation has two callers (stele#447): this walk, and `stele
// verify` run for a published release with no pins or subjects given.
// So the reading lives in receiver-free helpers both reach —
// PinRoots.Resolve for the pins, DeriveRelease for the subjects — and
// the walk keeps only what is its own: the findings it records and the
// order it records them in. One derivation, never a copy.

package assert

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/monumental-archive/stele/internal/evidence"
	"github.com/monumental-archive/stele/internal/placeholder"
	"github.com/monumental-archive/stele/internal/provenance"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/sha256sum"
	"github.com/monumental-archive/stele/internal/verify"
	"github.com/monumental-archive/stele/internal/workflow"
)

// DeepVerifier runs the verify engine over one release — interface-
// shaped so every guard in the walk stays table-tested; the CLI wires
// the real engine (single-engine law: assert re-verifies through the
// same code path a stranger runs).
type DeepVerifier interface {
	// Release proves the release: its provenance and, where the policy
	// declares one, its release decision. It reads the store through
	// the walk's one view of the release (stele#574).
	Release(
		ctx context.Context, c verify.Coords, rel *verify.Published, pins verify.Pins, store *verify.StoreView,
	) error
	// VSA proves the store-resident verdict over every subject; demand
	// carries the class-keyed names this release owes on top of the
	// universal set.
	VSA(
		ctx context.Context, c verify.Coords, contents verify.Contents, pins verify.Pins,
		store *verify.StoreView, demand verify.EnrichmentDemand,
	) error
	// SourceVSA proves one release tag's source verdict (stele#391)
	// from the asset's bytes: the read `verify source-vsa` runs.
	SourceVSA(ctx context.Context, c verify.Coords, envelope []byte, pins verify.Pins) error
}

// The two halves of the deep leg, as an unseen read names them.
const (
	deepRelease = "deep release check"
	deepVerdict = "deep verdict check"
	// deepSourceVerdict is the source-verdict half (stele#391).
	deepSourceVerdict = "deep source verdict check"
)

// fullDepth re-verifies one release through the engine. Refusals land
// in the taxonomy the walk already has: verdict refusals carry a
// vsa-prefixed assertion so the burned derivation and vsa debt lines
// apply to them exactly as to presence findings; everything else is
// the release engine's own refusal under the "deep" assertion,
// excusable only by a written debt line naming it.
func (w *evidenceWalk) fullDepth(ctx context.Context, rel *ReleaseView, contract *Contract, bundles []string) error {
	subject := rel.subject()

	// One check for the deep release leg, taken before its outcome is
	// known: the three ways it can fail are one obligation.
	deep := w.check(subject, "deep")

	pinned, err := w.pol.checksumPins(ctx, rel)
	if err != nil {
		if unseen(err) {
			return blind(deepRelease, subject, "checksum manifest", err)
		}

		deep.Diverged(err.Error())

		return nil
	}

	split := w.pol.splitChecksumPins(pinned)

	// What the release published somewhere other than its assets
	// (stele#329): no checksum manifest can name it, so it is read
	// from the document that can.
	subjects := slices.Concat(split.files, contract.RegistrySubjects)

	w.attestedSubjects(subject, subjects, rel.classBundles(ctx, bundles))

	if len(subjects) == 0 {
		deep.Diverged(w.pol.namesNoSubjects())

		return nil
	}

	// Both pinning documents are in hand exactly here, and nowhere
	// else in the walk (stele#219). Taken after the subject
	// derivation succeeds: an unreadable checksum manifest is one
	// cause, and `deep` has already spoken for it.
	w.checksumAgreement(subject, contract, pinned)

	// The plan as the decision's denominator (stele#158): what this
	// release planned to inventory, recovered from the obligations its
	// classes owe — derived once, beside the vocabulary it reads, never
	// re-spelled here.
	in := &ReleaseInputs{
		Contents: verify.Contents{Subjects: subjects, Coverage: w.pol.Coverage(), Origin: verify.OriginManifest},
		SBOMs:    verify.SBOMs{Assets: split.sboms, Planned: w.pol.PlannedInventories(contract, split.sboms)},
	}

	pins, resolved, err := w.releaseVerifies(ctx, rel, deep, in)
	if !resolved || !w.verdictDeclared(subject) {
		return err
	}

	if len(w.vsaFindings(subject)) > 0 {
		// Presence already found verdicts missing, and the burned
		// derivation has judged those findings. A deep check here
		// would re-red what the taxonomy has spoken for; a deep VSA
		// failure must mean present-but-refusing — a distinct defect
		// no burn excuses.
		w.log("assert: evidence: %s has presence-level verdict findings — deep verdict check yields to them", subject)

		return nil
	}

	return w.verdictVerifies(ctx, rel, in.Contents, pins, w.enrichmentDemand(subject, contract, subjects))
}

// fullDepth re-verifies one release that states no manifest, over what
// the forge lists. No class says what it owes beyond the universal set,
// so the verdict is asked for that set alone, as `stele verify vsa` asks.
func (w *listedWalk) fullDepth(ctx context.Context, rel *ReleaseView, in *ReleaseInputs) error {
	subject := rel.subject()

	pins, resolved, err := w.releaseVerifies(ctx, rel, w.check(subject, "deep"), in)
	if !resolved || !w.verdictDeclared(subject) {
		return err
	}

	return w.verdictVerifies(ctx, rel, in.Contents, pins, verify.EnrichmentDemand{})
}

// releaseVerifies hands one release to the engine, held to its signing
// pins and to the commit its tag points at. The engine's refusal is
// deep's divergence. It returns the pins, and found=false where there is
// nothing to verify by: the release names no pins or no commit, or, with
// an error, this run could not read them.
func (w *releaseWalk) releaseVerifies(
	ctx context.Context, rel *ReleaseView, deep report.Check, in *ReleaseInputs,
) (verify.Pins, bool, error) {
	subject := rel.subject()

	pins, err := rel.signingPins(ctx, w.roots)
	if err != nil {
		if unseen(err) {
			return verify.Pins{}, false, blind(deepRelease, subject, "signing pins", err)
		}

		deep.Diverged(err.Error())

		return verify.Pins{}, false, nil
	}

	commit, err := w.roots.Tags.TagCommit(ctx, rel.at.Owner, rel.at.Repo, rel.at.Tag)
	if err != nil {
		if unseen(err) {
			return verify.Pins{}, false, blind(deepRelease, subject, "tag commit", err)
		}

		deep.Diverged("the tag's commit is unreadable: " + err.Error())

		return verify.Pins{}, false, nil
	}

	if rerr := w.full.Verifier.Release(ctx, rel.at, &verify.Published{
		Commit: commit, Contents: in.Contents, SBOMs: in.SBOMs, Carried: in.Carried,
	}, pins, rel.store); rerr != nil {
		if unseen(rerr) {
			return verify.Pins{}, false, blind(deepRelease, subject, "release attestations", rerr)
		}

		deep.Diverged(rerr.Error())
	}

	return pins, true, nil
}

// verdictDeclared reports whether the trust authority declares a verdict
// obligation. Where it does not, the deep verdict half cannot run, and
// saying so is the honest output — a skip that logs is a bounded walk, a
// skip that does not is a green lie.
func (w *releaseWalk) verdictDeclared(subject string) bool {
	if !w.full.VerdictDeclared {
		w.log("assert: evidence: %s — the policy declares no trust.verdict; deep verdict check skipped", subject)
	}

	return w.full.VerdictDeclared
}

// verdictVerifies holds the store-resident verdict over a release's
// contents to the engine.
func (w *releaseWalk) verdictVerifies(
	ctx context.Context, rel *ReleaseView, contents verify.Contents, pins verify.Pins, demand verify.EnrichmentDemand,
) error {
	subject := rel.subject()

	vc := w.check(subject, "vsa:deep")
	if verr := w.full.Verifier.VSA(ctx, rel.at, contents, pins, rel.store, demand); verr != nil {
		if unseen(verr) {
			return blind(deepVerdict, subject, "verification summaries", verr)
		}

		vc.Diverged(verr.Error())
	}

	w.log("assert: evidence: %s re-verified at full depth", subject)

	return nil
}

// enrichmentDemand derives what this release's artifacts owe their
// enrichment claims (stele#206). An artifact the manifest failed to
// attribute is a finding, because attribution is owed.
func (w *evidenceWalk) enrichmentDemand(
	subject string, contract *Contract, subjects []verify.Subject,
) verify.EnrichmentDemand {
	ad := w.pol.EnrichmentDemand(contract, subjects)

	if c := w.check(subject, "manifest:attribution"); len(ad.Defects) > 0 {
		c.Diverged(strings.Join(ad.Defects, "; "))
	}

	return ad.Demand
}

// checksumPins reads the release's checksum manifest as what it is:
// every name it pins and the bytes it pins for it, in file order.
//
// It is the ONE reading of that document (stele#219). The subject
// derivation below classifies on top of this slice and the
// cross-check compares against it, so the two legs cannot come to
// different conclusions about what the checksum manifest says — the
// same share-the-definition rule that put one SHA256Hex across emit
// and verify. A line that is no record refuses it: a pin somebody
// damaged is not one nobody wrote.
func (e *EvidencePolicy) checksumPins(ctx context.Context, rel *ReleaseView) ([]verify.Subject, error) {
	raw, err := rel.Asset(ctx, *e.Checksums)
	if err != nil {
		return nil, fmt.Errorf("the checksum manifest is unreadable: %w", err)
	}

	records, err := sha256sum.Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%s is not a checksum file: %w", *e.Checksums, err)
	}

	pins := make([]verify.Subject, 0, len(records))
	for _, r := range records {
		pins = append(pins, verify.Subject{Name: r.Name, SHA256: r.SHA256})
	}

	return pins, nil
}

// checksumAgreement asks the one question no per-document check can:
// whether the release's two pinning documents describe the same bytes
// (stele#219). Each is internally consistent, and a name carrying one
// digest in the checksum manifest and another in the evidence
// manifest passes both — two pinning documents for one release that
// can silently disagree.
//
// Only the INTERSECTION of names is judged. A name in one document
// and not the other is sound and owned elsewhere: the evidence
// manifest cannot pin itself, the checksum manifest does pin it, and
// asset presence is the presence leg's obligation. Re-judging it here
// would red a release for the documents' own shapes.
func (w *evidenceWalk) checksumAgreement(subject string, contract *Contract, pinned []verify.Subject) {
	details := w.pol.checksumDisagreement(contract, pinned)

	// One check for one obligation — the two documents agree or they
	// do not — taken whether it holds or not, so an excuse for a
	// cross-check this run never performed cannot read as stale.
	if c := w.check(subject, "manifest:checksums"); len(details) > 0 {
		c.Diverged(strings.Join(details, "; "))
	}
}

// checksumDisagreement names every name the two pinning documents pin
// to different bytes — the comparison itself, which the walk records
// as a finding and the verb refuses on.
func (e *EvidencePolicy) checksumDisagreement(contract *Contract, pinned []verify.Subject) []string {
	var details []string

	for _, s := range pinned {
		declared, both := contract.Pins[s.Name]
		if !both || declared == s.SHA256 {
			continue
		}

		details = append(details, fmt.Sprintf("%s: %s pins %s, the evidence manifest pins %s",
			s.Name, *e.Checksums, s.SHA256, declared))
	}

	return details
}

// checksumSplit is the checksum manifest's pins by what they are to
// the verify engine: the files it verifies as subjects, and the SBOMs
// it reads as the decision's candidates.
type checksumSplit struct {
	files []verify.Subject
	sboms []verify.Subject
}

// splitChecksumPins classifies the checksum manifest's pins into the
// verify engine's subject list — the same manifest a stranger pins
// bytes against. SBOM candidates are the subset carrying the policy's
// SBOM suffix.
//
// It answers for the release's ASSETS and nothing else, so an empty
// answer is not a refusal here: a release whose every artifact lives
// in a registry pins only documents, correctly (stele#329). Whether
// the release names any subject at all is asked once, by the caller,
// with both halves in hand.
func (e *EvidencePolicy) splitChecksumPins(pinned []verify.Subject) checksumSplit {
	var split checksumSplit

	for _, s := range pinned {
		// The checksum manifest pins evidence documents beside the
		// artifacts, and a document about the release is not a subject
		// of its build (measured on v0.5.0: provenance covers exactly
		// the artifacts — a bundle cannot vouch for itself). Documents
		// are excluded from the provenance subject set; SBOMs travel
		// separately as the decision candidates, which is why they are
		// taken FIRST: the shared classifier calls an SBOM a document,
		// and this walk needs the subset by name.
		switch {
		case strings.HasSuffix(s.Name, *e.SBOMSuffix):
			split.sboms = append(split.sboms, s)
		case e.Classify(s.Name) == evidence.TypeEvidence:
		default:
			split.files = append(split.files, s)
		}
	}

	return split
}

// attestedSubjects holds what the release claims it shipped — the
// files its checksum manifest pins and the registry subjects its
// evidence manifest names (stele#329) — against its own provenance: a
// subject a class bundle attests that neither document names is a
// release whose claim and whose evidence disagree about what it
// shipped, and that is the `manifest:subjects` finding.
//
// The claim comes first on purpose. A list read back out of the proofs
// can only ever say that the proofs which exist are sound; an artifact
// published with no proof at all is invisible to it, and visible to a
// list the release wrote.
//
// The bundles are the ones the presence leg read, and a read it could
// not make ended the walk there: what fails here is a bundle that was
// read and says nothing usable.
func (w *evidenceWalk) attestedSubjects(subject string, claimed []verify.Subject, bundles []classBundle) {
	// One check for one obligation, taken whether it holds or not — an
	// excuse for a cross-check this run never performed must not read
	// as stale.
	c := w.check(subject, "manifest:subjects")

	attested, err := readProvenanceSubjects(bundles)
	if err != nil {
		c.Diverged(err.Error())

		return
	}

	if stray := unclaimed(attested, subjectSet(claimed)); len(stray) > 0 {
		c.Diverged(w.pol.strayMessage(stray))
	}
}

// strayMessage is the one spelling of a release whose provenance
// attests subjects its claim does not name.
func (e *EvidencePolicy) strayMessage(stray []string) string {
	return "provenance attests subject(s) neither " + *e.Checksums +
		" nor the evidence manifest names: " + strings.Join(stray, "; ")
}

// namesNoSubjects is the one spelling of a release that claims no
// artifact at all.
func (e *EvidencePolicy) namesNoSubjects() string {
	return "the release names no artifact subjects — " + *e.Checksums + " pins no artifact and the evidence" +
		" manifest names none: a release that claims nothing verifies nothing"
}

// subjectSet keys subjects the way the verify engine does: digest and
// name together, because two artifacts may share either one alone.
func subjectSet(subjects []verify.Subject) map[string]bool {
	out := make(map[string]bool, len(subjects))
	for _, s := range subjects {
		out[s.SHA256+"  "+s.Name] = true
	}

	return out
}

// unclaimed lists the attested subjects the claim does not name.
func unclaimed(attested []verify.Subject, claimed map[string]bool) []string {
	var out []string

	for _, s := range attested {
		if line := s.SHA256 + "  " + s.Name; !claimed[line] {
			claimed[line] = true

			out = append(out, s.Name+" (sha256:"+s.SHA256+")")
		}
	}

	return out
}

// readProvenanceSubjects reads every subject the release's present class
// bundles attest PROVENANCE over, named and digested. Provenance only:
// its subjects are the artifacts of the build by definition, while a
// verdict or a triage statement riding the same asset is a claim about
// them and names nothing new.
//
// It takes the assets as their caller read them. The walk hands it the
// ones the presence leg judged — the same answers, so the two legs
// cannot disagree about what the release's evidence says.
func readProvenanceSubjects(bundles []classBundle) ([]verify.Subject, error) {
	var out []verify.Subject

	for _, b := range bundles {
		if b.err != nil {
			return nil, fmt.Errorf("%s is unreadable: %w", b.name, b.err)
		}

		subjects, err := bundleSubjects(b.raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", b.name, err)
		}

		out = append(out, subjects...)
	}

	return out, nil
}

// bundleSubjects reads the provenance subjects out of one bundle
// asset. A provenance subject with no name or no sha256 digest is a
// refusal, not a skip: the verify engine asks for a subject by both,
// and one this walk dropped would be an artifact nobody verified.
func bundleSubjects(raw []byte) ([]verify.Subject, error) {
	var out []verify.Subject

	err := eachStatement(raw, func(line int, stmt *stmtSubjects) error {
		if stmt.PredicateType == nil || *stmt.PredicateType != provenance.PredicateType {
			return nil
		}

		for _, s := range stmt.Subject {
			d, ok := s.Digest["sha256"]
			if s.Name == nil || *s.Name == "" || !ok || !hex64OnlyRE.MatchString(d) {
				return fmt.Errorf("bundle line %d: a provenance subject carries no name or no sha256 digest", line)
			}

			out = append(out, verify.Subject{Name: *s.Name, SHA256: d})
		}

		return nil
	})

	return out, err
}

// PinRoots is what resolving a release's signing pins needs: the tag
// resolver, the roots the policy's trust identities name, and
// the release workflow the policy declares (stele#448). Built
// by NewPinRoots, so the walk and the verb derive the roots from the
// identities one way (stele#447).
type PinRoots struct {
	// Tags resolves a release tag to its commit — read through git, by
	// the same resolution the tag audit uses (stele#384).
	Tags                          TagResolver
	MachineryOwner, MachineryRepo string
	SignerWorkflow                placeholder.Repository
	// SelfSigned marks the self-attesting topology: the signer
	// identity is templated to the repository under verification, so
	// pins derive from each release's own tag, no machinery hop.
	SelfSigned bool
	// Publish is the policy's evidence.publish: where a release
	// is published from. Every caller sets it from the policy it
	// holds; nil is the policy declaring none.
	Publish *PublishPolicy
}

// NewPinRoots derives the pin-resolution roots from the policy's
// trust identities. verifierWorkflow is empty when the policy declares
// no verdict obligation, and a role when each repository verifies its
// own releases: neither names one machinery repository, so it is then
// unknown, and no release is read as the machinery's own.
func NewPinRoots(tags TagResolver, verifierWorkflow, signerWorkflow placeholder.Repository) (PinRoots, error) {
	const ownerRepoPath = 3

	if tags == nil {
		return PinRoots{}, errors.New("pin resolution needs a tag resolver: the pins are read through git")
	}

	roots := PinRoots{
		Tags:           tags,
		SignerWorkflow: signerWorkflow,
		SelfSigned:     signerWorkflow.Templated(),
	}

	if verifierWorkflow == (placeholder.Repository{}) || verifierWorkflow.Templated() {
		return roots, nil
	}

	// A literal, so it is filled with nothing.
	literal := verifierWorkflow.For("", "")

	parts := strings.SplitN(literal, "/", ownerRepoPath)
	if len(parts) < ownerRepoPath {
		return PinRoots{}, fmt.Errorf("verifier workflow %q does not name owner/repo/path", literal)
	}

	roots.MachineryOwner, roots.MachineryRepo = parts[0], parts[1]

	return roots, nil
}

// Resolve derives the machinery and signer pins for one release from
// the trees a stranger can read, through the one workflow reader
// (internal/workflow) and nothing that names a file: the declared
// publish stub at the tag makes one job-level call into the declared
// machinery at one full commit — the machinery pin — and the workflow
// that call names, read at that commit, calls the signer at one commit
// — the signer pin, derived as `derive signer-digest` derives it
// (workflow.PinnedCommit). The machinery repository's own releases
// run at the tag: their declared self stub calls the machinery
// locally.
func (r *PinRoots) Resolve(ctx context.Context, rel *ReleaseView) (verify.Pins, error) {
	// The self-attesting topology (#82): a templated signer identity
	// means every repository signs for itself — there is no foreign
	// machinery tree to hop through, and both pins ARE the release
	// commit: the certificate names the repo's own workflow at the
	// tag, and its signer digest is the tag's commit.
	if r.SelfSigned {
		sha, err := r.Tags.TagCommit(ctx, rel.at.Owner, rel.at.Repo, rel.at.Tag)
		if err != nil {
			return verify.Pins{}, fmt.Errorf("the tag's commit is unreadable: %w", err)
		}

		return verify.Pins{Machinery: sha, Signer: sha}, nil
	}

	pub := r.Publish
	if pub == nil {
		return verify.Pins{}, errors.New("no evidence.publish is declared and the signer identity is not" +
			" templated — the release workflow is undeclared, so the pins cannot be derived;" +
			" the publisher's policy declares it")
	}

	if rel.at.Owner == r.MachineryOwner && rel.at.Repo == r.MachineryRepo {
		return r.ownMachinery(ctx, rel)
	}

	stub, err := readStub(ctx, rel, *pub.StubPath)
	if err != nil {
		return verify.Pins{}, err
	}

	call, err := stubCall(stub, *pub.StubUses, *pub.StubPath+" at "+rel.at.Tag)
	if err != nil {
		return verify.Pins{}, err
	}

	signer, err := r.signerAt(ctx, rel, call.Owner, call.Repo, call.Path, call.Version)
	if err != nil {
		return verify.Pins{}, err
	}

	return verify.Pins{Machinery: call.Version, Signer: signer}, nil
}

// ownMachinery resolves a release of the machinery repository itself:
// its machinery pin is the tag's commit, and the workflow its declared
// self stub calls locally carries the signer pin at that commit.
func (r *PinRoots) ownMachinery(ctx context.Context, rel *ReleaseView) (verify.Pins, error) {
	if r.Publish.SelfStubPath == nil {
		return verify.Pins{}, fmt.Errorf("%s carries its own machinery, and evidence.publish declares no"+
			" selfStubPath — the stub its releases run is undeclared", rel.at.Slug())
	}

	sha, err := r.Tags.TagCommit(ctx, rel.at.Owner, rel.at.Repo, rel.at.Tag)
	if err != nil {
		return verify.Pins{}, fmt.Errorf("the tag's commit is unreadable: %w", err)
	}

	self, err := readStub(ctx, rel, *r.Publish.SelfStubPath)
	if err != nil {
		return verify.Pins{}, err
	}

	path, err := selfCall(self, *r.Publish.SelfStubPath+" at "+rel.at.Tag)
	if err != nil {
		return verify.Pins{}, err
	}

	signer, err := r.signerAt(ctx, rel, rel.at.Owner, rel.at.Repo, path, sha)
	if err != nil {
		return verify.Pins{}, err
	}

	return verify.Pins{Machinery: sha, Signer: signer}, nil
}

// readStub reads a declared stub at the tag. Absent is its own
// refusal: a release with no stub has no release workflow to read,
// which is not a stub that pins badly.
func readStub(ctx context.Context, rel *ReleaseView, path string) ([]byte, error) {
	stub, ok, err := rel.FileAtTag(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("the publish workflow at the tag is unreadable: %w", err)
	}

	if !ok {
		return nil, fmt.Errorf("the publish workflow %s is absent at %s — the release names no workflow it was"+
			" published through", path, rel.at.Tag)
	}

	return stub, nil
}

// signerAt reads the machinery workflow a stub called, at the commit it
// called it, and derives the signer pin from its job-level calls.
func (r *PinRoots) signerAt(ctx context.Context, rel *ReleaseView, owner, repo, path, pin string) (string, error) {
	content, ok, err := rel.FileAtCommit(ctx, owner, repo, path, pin)
	if err != nil {
		return "", fmt.Errorf("the machinery publish workflow at %.12s is unreadable: %w", pin, err)
	}

	if !ok {
		return "", fmt.Errorf("the machinery repository carries no publish workflow %s at %.12s", path, pin)
	}

	subject := fmt.Sprintf("the machinery publish workflow %s/%s/%s at %.12s", owner, repo, path, pin)

	signer, err := workflow.PinnedCommit([]workflow.File{{Name: path, Content: content}},
		r.SignerWorkflow.For(rel.at.Owner, rel.at.Repo), subject)
	if err != nil {
		return "", fmt.Errorf("the provenance identity cannot be derived: %w", err)
	}

	return signer, nil
}

// fullCommitRE is a pin by commit as a workflow reference spells it.
var fullCommitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)

// stubCall is the ONE job-level call a publish stub makes into the
// declared machinery, read through internal/workflow: a comment, a
// step's `uses:` and a string in a `run:` block are not calls. None, a
// call at a moving ref, two commits, or two workflows are each refused
// by name — the release must state one machinery at one commit.
func stubCall(stub []byte, stubUses, subject string) (workflow.Ref, error) {
	doc, err := workflow.Parse(stub)
	if err != nil {
		return workflow.Ref{}, fmt.Errorf("%s: %w", subject, err)
	}

	var calls []workflow.Ref

	for _, job := range doc.Jobs {
		if job.Uses == "" {
			continue
		}

		ref, err := workflow.ParseRef(job.Uses)
		if err != nil {
			return workflow.Ref{}, fmt.Errorf("%s: jobs.%s.uses: %w", subject, job.Name, err)
		}

		if !underStubUses(ref, stubUses) {
			continue
		}

		if !fullCommitRE.MatchString(ref.Version) {
			return workflow.Ref{}, fmt.Errorf("%s calls %s at %q (jobs.%s), which is not a commit — a moving ref"+
				" pins no machinery", subject, ref.Path, ref.Version, job.Name)
		}

		calls = append(calls, ref)
	}

	return oneCall(calls, stubUses, subject)
}

// underStubUses reports whether a job-level call reaches the declared
// machinery: owner and repository compared without case, as the
// platform resolves them, and the path prefix exactly, as a path.
func underStubUses(ref workflow.Ref, stubUses string) bool {
	const segments = 3

	parts := strings.SplitN(strings.TrimPrefix(stubUses, "/"), "/", segments)
	if ref.Local || len(parts) < segments {
		return false
	}

	return strings.EqualFold(ref.Owner, parts[0]) && strings.EqualFold(ref.Repo, parts[1]) &&
		strings.HasPrefix(ref.Path, parts[2])
}

// oneCall answers the stub's call when it made exactly one, refusing
// none, two commits and two workflows by name.
func oneCall(calls []workflow.Ref, stubUses, subject string) (workflow.Ref, error) {
	if len(calls) == 0 {
		return workflow.Ref{}, fmt.Errorf("%s calls nothing under %s — no machinery pin to derive", subject, stubUses)
	}

	commits, paths := map[string]bool{}, map[string]bool{}
	for _, c := range calls {
		commits[c.Version], paths[c.Path] = true, true
	}

	if len(commits) > 1 {
		return workflow.Ref{}, fmt.Errorf("%s calls %s at more than one commit — a release states its machinery"+
			" once: %s", subject, stubUses, strings.Join(slices.Sorted(maps.Keys(commits)), " "))
	}

	if len(paths) > 1 {
		return workflow.Ref{}, fmt.Errorf("%s calls more than one workflow under %s — which one publishes is"+
			" not stated: %s", subject, stubUses, strings.Join(slices.Sorted(maps.Keys(paths)), " "))
	}

	return calls[0], nil
}

// selfCall is the path of the ONE workflow a self stub calls in its own
// repository — the machinery, run at the caller's own commit.
func selfCall(stub []byte, subject string) (string, error) {
	doc, err := workflow.Parse(stub)
	if err != nil {
		return "", fmt.Errorf("%s: %w", subject, err)
	}

	paths := map[string]bool{}

	for _, job := range doc.Jobs {
		if job.Uses == "" {
			continue
		}

		ref, err := workflow.ParseRef(job.Uses)
		if err != nil {
			return "", fmt.Errorf("%s: jobs.%s.uses: %w", subject, job.Name, err)
		}

		if ref.Local {
			paths[ref.Path] = true
		}
	}

	switch len(paths) {
	case 0:
		return "", fmt.Errorf("%s calls no workflow of its own repository — no machinery to read", subject)
	case 1:
		for p := range paths {
			return p, nil
		}
	}

	return "", fmt.Errorf("%s calls more than one workflow of its own repository — which one publishes is"+
		" not stated: %s", subject, strings.Join(slices.Sorted(maps.Keys(paths)), " "))
}

// FullDepth is everything the full-depth leg needs beyond the walk:
// the engine (behind the seam) and the pin-resolution roots derived
// from the policy — the machinery repository is the verifier
// workflow's own, a fact of the identity, not a second declaration.
type FullDepth struct {
	// PinRoots resolves each release's pins — the one derivation the
	// verb shares (stele#447).
	PinRoots

	Verifier DeepVerifier
	// VerdictDeclared reports whether the policy declares a
	// trust.verdict — undeclared, the deep verdict half skips with a
	// log line, never a silent pass and never a refusal of the walk.
	VerdictDeclared bool
}

// NewFullDepth derives the pin-resolution roots from the verify
// policy's trust identities. verifierWorkflow is empty when the
// policy declares no verdict obligation.
func NewFullDepth(
	v DeepVerifier, tags TagResolver, verifierWorkflow, signerWorkflow placeholder.Repository,
) (*FullDepth, error) {
	if tags == nil {
		return nil, errors.New("full depth needs a tag resolver: the pins are read through git")
	}

	roots, err := NewPinRoots(tags, verifierWorkflow, signerWorkflow)
	if err != nil {
		return nil, err
	}

	return &FullDepth{Verifier: v, PinRoots: roots, VerdictDeclared: verifierWorkflow != (placeholder.Repository{})}, nil
}

// SBOMSuffix reports the policy's SBOM asset suffix — the naming
// convention an inventory is published under, which is org data and
// therefore never a literal in a judge.
func (p *Policy) SBOMSuffix() string {
	if p.Evidence == nil || p.Evidence.SBOMSuffix == nil {
		return ""
	}

	return *p.Evidence.SBOMSuffix
}

// Coverage is how the policy holds a release's provenance to what the
// release shipped: exactly, where it declares how a release states its
// contents, and by what the forge lists, where it declares no evidence
// section (a nil receiver). The one rule every caller of the engine
// passes the stance by.
func (e *EvidencePolicy) Coverage() verify.Coverage {
	if e == nil {
		return verify.CoverageListed
	}

	return verify.CoverageExact
}

// ReleaseInputs is what one published release states about itself, as
// the verify engine takes it: what it shipped, and the SBOM assets with
// the inventory plan they are the denominator of.
type ReleaseInputs struct {
	Contents verify.Contents
	SBOMs    verify.SBOMs
	// Carried is the release's own provenance, found where its assets
	// were read to learn what it holds.
	Carried verify.Carried
}

// DeriveRelease reads the subjects, SBOM assets and inventory plan one
// release's own published evidence states — the deep walk's reading,
// composed for a caller that holds no walk (stele#447: `stele verify`
// run with no --subjects). Every step is the helper the walk calls;
// what differs is only what a failure is. The walk records a finding
// and carries on judging; this derivation has no journal, so each of
// the walk's findings about the release's claim is a refusal here,
// spelled as the walk spells it. A refused derivation is never a
// narrower list: a subject list a verifier was handed short is a
// verdict about less than the release shipped.
//
// The one exception is an owed class bundle the release does not
// carry. The walk records its absence and reads the bundles that are
// present; so does this, logged, because the bundles here only
// cross-check the claim — the attestations themselves are the
// engine's to fetch and prove, from the store.
func (e *EvidencePolicy) DeriveRelease(
	ctx context.Context, rel *ReleaseView, log Logf,
) (*ReleaseInputs, error) {
	assets, err := rel.Assets(ctx)
	if err != nil {
		return nil, fmt.Errorf("the assets of %s are unreadable: %w", rel, err)
	}

	have := make(map[string]bool, len(assets))
	for _, a := range assets {
		have[a] = true
	}

	if !have[*e.ManifestAsset] {
		return nil, fmt.Errorf("%s carries no %s — nothing says what the release shipped", rel, *e.ManifestAsset)
	}

	contract, err := e.Contract(ctx, rel)
	if err != nil {
		return nil, err
	}

	owed := e.presentBundles(e.owedBundles(contract), have)
	for _, b := range slices.Sorted(maps.Keys(owed.absent)) {
		log("%s: the owed class bundle %s is absent — the claim is cross-checked against the bundles present",
			rel, b)
	}

	pinned, err := e.checksumPins(ctx, rel)
	if err != nil {
		return nil, err
	}

	split := e.splitChecksumPins(pinned)

	if details := e.checksumDisagreement(contract, pinned); len(details) > 0 {
		return nil, errors.New(strings.Join(details, "; "))
	}

	attested, err := readProvenanceSubjects(rel.classBundles(ctx, owed.present))
	if err != nil {
		return nil, err
	}

	subjects := slices.Concat(split.files, contract.RegistrySubjects)
	if stray := unclaimed(attested, subjectSet(subjects)); len(stray) > 0 {
		return nil, errors.New(e.strayMessage(stray))
	}

	if len(subjects) == 0 {
		return nil, errors.New(e.namesNoSubjects())
	}

	return &ReleaseInputs{
		Contents: verify.Contents{Subjects: subjects, Coverage: e.Coverage(), Origin: verify.OriginManifest},
		SBOMs:    verify.SBOMs{Assets: split.sboms, Planned: e.PlannedInventories(contract, split.sboms)},
	}, nil
}
