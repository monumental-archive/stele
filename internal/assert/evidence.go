// The evidence walk: nothing ships unattested. For every non-draft
// release of every repository in the population that the policy judges
// (ReleaseTags), the classes the release DECLARED (its contract)
// resolve through the policy into required assets, and every subject
// the attached bundles cover must carry a VSA in the attestation store:
// a verdict over exactly what the evidence covers, with no second
// derivation of the subject set.
//
// A policy that declares no evidence section says nothing of how a
// release states its contents, so each release is judged by what the
// forge lists instead (stele#771): provenance is published for every
// artifact it lists and, at full depth, the release verifies as `stele verify
// release` verifies it.
//
// The two report-not-fail categories are typed, not interchangeable
// (the report package's exception law): debt is a human-declared
// exception parsed from a committed file; burned is DERIVED here from
// run history and only ever excuses vsa findings — a verdict missing
// from a release that published cleanly stays red.

package assert

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/monumental-archive/stele/internal/dsse"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/intoto"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/placeholder"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/population"
	"github.com/monumental-archive/stele/internal/provenance"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
	"github.com/monumental-archive/stele/internal/vsa"
)

var hex64OnlyRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Evidence walks the population's releases and seals the
// completeness verdict. Whether the policy declares an evidence section
// is asked here, once: it decides which of the two walks runs. The journal arrives carrying the committed
// file's declared exceptions and leaves carrying every check this
// walk performed; burned exceptions are derived into it as the walk
// derives them. runFacts are the caller's facts about the run itself
// — the trust material it held, which the walk cannot know and the
// document must record.
func Evidence(
	ctx context.Context, pol *Policy, pop *population.Set, forge gh.Forge, att Attestor,
	j *report.Journal, pinFiles map[string][]byte, full *FullDepth, log Logf, runFacts ...report.Fact,
) (*report.Report, error) {
	repos, err := EvidenceSubjects.Enumerate(pop)
	if err != nil {
		return nil, err
	}

	base := &releaseWalk{
		judged: pol.ReleaseTags().Published("assert: evidence", log),
		org:    pop.Owner(), subject: pop.Subject(),
		forge: forge, full: full, j: j, log: log,
	}

	if full != nil {
		roots := full.PinRoots
		base.roots = &roots
	}

	covers := "releases from each repository's start"

	if e := pol.Evidence; e != nil {
		covers += ", rolling images and base pins"
		err = newEvidenceWalk(base, pol, e, att).run(ctx, repos, pinFiles)
	} else {
		err = (&listedWalk{releaseWalk: base, build: pol.Build}).run(ctx, repos, pol.contentsOrigin())
	}

	if err != nil {
		return nil, err
	}

	facts := append(append([]report.Fact{}, runFacts...),
		report.Fact{Name: "releasesChecked", Value: strconv.Itoa(base.checked)},
		report.Fact{Name: "coverage", Value: string(pol.Evidence.Coverage())},
		report.Fact{Name: "subjects", Value: string(pol.contentsOrigin())})

	return report.Seal("assert evidence", base.subject, report.PopulationFromListing(base.checked, covers), j,
		report.NoCanary(), report.NoJudgedSet(), facts...), nil
}

// releaseWalk is the part of the audit that asks nothing of the
// evidence section: the judged releases of each repository, and where
// what is found about them is recorded.
type releaseWalk struct {
	// judged picks one repository's judged releases out of its listing.
	judged  func(repo string, published []string) []string
	org     string
	subject string
	forge   gh.Forge
	full    *FullDepth
	// roots are full depth's pin roots, nil at presence depth.
	roots   *PinRoots
	j       *report.Journal
	log     Logf
	checked int
}

// releases hands each judged release of one repository to judge.
func (w *releaseWalk) releases(
	ctx context.Context, repo string, judge func(context.Context, *ReleaseView) error,
) error {
	tags, err := w.forge.ReleaseTags(ctx, w.org, repo)
	if err != nil {
		return fmt.Errorf("assert: releases of %s/%s: %w", w.org, repo, err)
	}

	for _, tag := range w.judged(repo, tags) {
		w.checked++

		if err := judge(ctx, NewReleaseView(w.forge, w.org, repo, tag)); err != nil {
			return err
		}
	}

	return nil
}

// evidenceWalk is the audit under a declared evidence section: every
// leg here reads pol, so none can run for a policy that declares none.
type evidenceWalk struct {
	*releaseWalk

	pol  *EvidencePolicy
	tags *TagsPolicy
	// signer is the provenance signer a rolling image is held to.
	signer   *placeholder.Repository
	attestor Attestor
}

// newEvidenceWalk is the walk over base's releases by the section e,
// which also says what a release is published from.
func newEvidenceWalk(base *releaseWalk, pol *Policy, e *EvidencePolicy, att Attestor) *evidenceWalk {
	if base.roots != nil {
		base.roots.Publish = e.Publish
	}

	return &evidenceWalk{releaseWalk: base, pol: e, tags: pol.Tags, signer: pol.ProvenanceSigner, attestor: att}
}

// run judges every repository's releases, rolling image and bases, then
// the bases the policy's own checkout pins.
func (w *evidenceWalk) run(ctx context.Context, repos []string, pinFiles map[string][]byte) error {
	for _, repo := range repos {
		if err := w.releases(ctx, repo, w.release); err != nil {
			return err
		}

		if err := w.continuous(ctx, repo); err != nil {
			return err
		}

		if err := w.baseImagesInRepo(ctx, repo); err != nil {
			return err
		}
	}

	return w.baseImagesInCheckout(ctx, pinFiles)
}

func (w *evidenceWalk) release(ctx context.Context, rel *ReleaseView) error {
	subject := rel.subject()

	assets, err := rel.Assets(ctx)
	if err != nil {
		return fmt.Errorf("assert: assets of %s: %w", rel, err)
	}

	have := make(map[string]bool, len(assets))
	for _, a := range assets {
		have[a] = true
	}

	if c := w.check(subject, *w.pol.ManifestAsset); !have[*w.pol.ManifestAsset] {
		c.Diverged("the evidence manifest is absent — nothing says what this release shipped")

		return nil
	}

	contract, err := w.pol.Contract(ctx, rel)
	if err != nil {
		return err
	}

	w.log("assert: evidence: %s", subject)

	bundles := w.requiredAssets(subject, contract, assets, have)
	sourceVerdict := w.sourceVerdictPresent(rel, have)

	if err := w.storeVerdicts(ctx, rel, rel.classBundles(ctx, bundles)); err != nil {
		return err
	}

	if w.full != nil {
		if err := w.fullDepth(ctx, rel, contract, bundles); err != nil {
			return err
		}

		return w.sourceVerdictDeep(ctx, rel, sourceVerdict)
	}

	return nil
}

// assertProvenance is the one obligation a release owes at presence depth
// under a policy that declares no evidence section.
const assertProvenance = "provenance"

// listedWalk is the audit under a policy that declares no evidence
// section: each release is judged by the files the forge lists.
type listedWalk struct {
	*releaseWalk

	// build says which of the listed files the build claims; nil claims
	// every one.
	build *policy.Build
}

// run says which walk this is, once, and judges every repository's
// releases.
func (w *listedWalk) run(ctx context.Context, repos []string, origin verify.Origin) error {
	by := "what the forge lists"
	if origin == verify.OriginDeclared {
		by = "the artifacts build.artifacts names among what the forge lists"
	}

	w.log("assert: evidence: the policy declares no evidence section; each release is judged by %s", by)

	for _, repo := range repos {
		if err := w.releases(ctx, repo, w.release); err != nil {
			return err
		}
	}

	return nil
}

// release asks whether provenance is published for every artifact of one
// release, and at full depth whether the release verifies. A claim the
// release does not hold is a finding; every other refusal is a read this
// run could not make, and never a shorter list. A release that lists no
// artifact published nothing to verify, so nothing is asked of it.
func (w *listedWalk) release(ctx context.Context, rel *ReleaseView) error {
	subject := rel.subject()

	in, err := ListedRelease(ctx, rel, w.build)

	var claim *claimError

	switch {
	case errors.As(err, &claim):
		w.check(subject, assertProvenance).Diverged(claim.Error())

		return nil
	case err != nil:
		return blind(assertProvenance, subject, "published files", err)
	case len(in.Contents.Subjects) == 0:
		w.log("assert: evidence: %s lists no artifact; nothing is owed", subject)

		return nil
	}

	w.log("assert: evidence: %s", subject)

	if err := w.provenancePublished(ctx, rel, in); err != nil {
		return err
	}

	if w.full == nil {
		return nil
	}

	return w.fullDepth(ctx, rel, in)
}

// provenancePublished asks that each subject has a provenance statement in
// the attestation store or in a bundle the release carries, and names each
// that has none. Any other attestation is not one: a forge attests the
// files of a release itself, whoever built them.
func (w *listedWalk) provenancePublished(ctx context.Context, rel *ReleaseView, in *ReleaseInputs) error {
	subject := rel.subject()
	published := w.check(subject, assertProvenance)
	carried := map[string]bool{}

	for _, b := range in.Carried.Bundles {
		if stmt, ok := provenanceIn(b); ok {
			for _, s := range stmt.Subject {
				carried[s.Digest[intoto.AlgSHA256]] = true
			}
		}
	}

	var bare []string

	for _, s := range in.Contents.Subjects {
		stored, err := rel.store.Bundles(ctx, rel.at.Slug(), s.SHA256)
		if err != nil {
			return blind(assertProvenance, subject, "attestations in the store", err)
		}

		held := slices.ContainsFunc(stored, func(b verify.StoredBundle) bool {
			_, ok := provenanceIn(b)

			return ok
		})

		if !held && !carried[s.SHA256] {
			bare = append(bare, s.Name+" (sha256:"+s.SHA256+")")
		}
	}

	if len(bare) > 0 {
		published.Diverged("no provenance is published for " + strings.Join(bare, "; "))
	}

	return nil
}

// provenanceIn is the statement of a bundle that claims to be provenance,
// by the peek the verifier chooses the bundles it opens with. Nothing here
// is verified. A bundle that holds no statement claims nothing.
func provenanceIn(b verify.StoredBundle) (*intoto.Statement, bool) {
	payload, err := trust.PeekStatement(b.Bundle)
	if err != nil {
		return nil, false
	}

	stmt, err := intoto.Parse(payload)
	if err != nil || stmt.PredicateType == nil || *stmt.PredicateType != provenance.PredicateType {
		return nil, false
	}

	return stmt, true
}

// sourceVerdictPresent judges the source-verdict obligation at
// presence depth (stele#391) and reports whether the asset is there
// to be verified. A repository that signs no tags owes none: a tag
// nobody signed cannot be bound by a verdict.
func (w *evidenceWalk) sourceVerdictPresent(rel *ReleaseView, have map[string]bool) bool {
	subject := rel.subject()

	if w.pol.SourceVerdictBundle == nil {
		return false
	}

	if duty := SourceVerdictOwed(w.pol, w.tags, rel.at.Repo); !duty.Owed {
		w.log("assert: evidence: %s owes no source verdict — %s", subject, duty.Why)

		return false
	}

	asset := *w.pol.SourceVerdictBundle
	if c := w.check(subject, asset); !have[asset] {
		c.Diverged("the source verdict for the tag is absent")

		return false
	}

	return true
}

// sourceVerdictDeep re-verifies a present source verdict through the
// verify engine — the single-release read a stranger runs, the same
// depth split the release decision has: presence asks that it exists,
// full depth that it verifies.
func (w *evidenceWalk) sourceVerdictDeep(ctx context.Context, rel *ReleaseView, present bool) error {
	if !present {
		return nil
	}

	subject := rel.subject()
	asset := *w.pol.SourceVerdictBundle
	c := w.check(subject, asset+":deep")

	envelope, err := rel.Asset(ctx, asset)
	if err != nil {
		if unseen(err) {
			return blind(deepSourceVerdict, subject, asset, err)
		}

		c.Diverged(err.Error())

		return nil
	}

	pins, err := rel.signingPins(ctx, w.roots)
	if err != nil {
		if unseen(err) {
			return blind(deepSourceVerdict, subject, "signing pins", err)
		}

		c.Diverged(err.Error())

		return nil
	}

	if verr := w.full.Verifier.SourceVSA(ctx, rel.at, envelope, pins); verr != nil {
		if unseen(verr) {
			return blind(deepSourceVerdict, subject, "source verdict", verr)
		}

		c.Diverged(verr.Error())
	}

	return nil
}

// requiredAssets judges the asset obligations and returns the bundle
// assets that are PRESENT — the subject-set derivation reads exactly
// the evidence the release ships.
func (w *evidenceWalk) requiredAssets(
	subject string, contract *Contract, assets []string, have map[string]bool,
) []string {
	if c := w.check(subject, "sbom"); !anySuffix(assets, *w.pol.SBOMSuffix) {
		c.Diverged("no asset carries the SBOM suffix " + *w.pol.SBOMSuffix)
	}

	if c := w.check(subject, *w.pol.Checksums); !have[*w.pol.Checksums] {
		c.Diverged("the checksum manifest is absent")
	}

	for _, class := range contract.Classes {
		cp, ok := w.pol.Classes[class]
		if c := w.check(subject, "class:"+class); !ok {
			c.Diverged("the contract names a class the policy does not define")
		}

		for _, ob := range cp.AssetPrefixes {
			if c := w.check(subject, *ob.Prefix); !anyPrefix(assets, *ob.Prefix) {
				c.Diverged("no asset carries the required prefix")
			}
		}
	}

	required := w.pol.owedBundles(contract)
	owed := w.pol.presentBundles(required, have)

	for _, b := range required {
		if c := w.check(subject, b); owed.absent[b] {
			c.Diverged("the class bundle is absent")
		}
	}

	return owed.present
}

// owedBundles names the class bundles the contract owes, in class
// order. A class the policy does not define owes nothing here — the
// walk records it as its own finding.
func (e *EvidencePolicy) owedBundles(contract *Contract) []string {
	var required []string

	for _, class := range contract.Classes {
		required = append(required, e.Classes[class].Bundles...)
	}

	return required
}

// bundleSplit is the class bundles a release owes by whether it carries
// them: the present ones under the names they ship as, the absent ones
// as a set.
type bundleSplit struct {
	present []string
	absent  map[string]bool
}

// presentBundles answers which owed bundles the release carries, and
// which it does not. One bundle covering the whole release truthfully
// takes the umbrella name — the single-bundle case.
func (e *EvidencePolicy) presentBundles(required []string, have map[string]bool) bundleSplit {
	//mutants:equivalent conditional_binary 14 == <= with nothing owed, nothing below asks for the umbrella
	umbrella := len(required) == 1 && have[*e.UmbrellaBundle]

	split := bundleSplit{absent: map[string]bool{}}

	for _, b := range required {
		switch {
		case have[b]:
			split.present = append(split.present, b)
		case umbrella:
			split.present = append(split.present, *e.UmbrellaBundle)
		default:
			split.absent[b] = true
		}
	}

	return split
}

// bundleLine is one line of a bundle asset — a Sigstore bundle whose
// DSSE envelope carries the statement (foreign envelope, judged
// leniently; the statement inside is judged downstream).
type bundleLine struct {
	DSSEEnvelope *struct {
		Payload *string `json:"payload"`
	} `json:"dsseEnvelope"`
}

// stmtSubjects is the minimal statement read the subject derivation
// needs.
type stmtSubjects struct {
	Subject []struct {
		Name   *string           `json:"name"`
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	PredicateType *string `json:"predicateType"`
}

// storeVerdicts asserts a store-resident VSA over every subject the
// present bundles cover.
func (w *evidenceWalk) storeVerdicts(ctx context.Context, rel *ReleaseView, bundles []classBundle) error {
	subject := rel.subject()
	seen := map[string]bool{}

	for _, bundle := range bundles {
		readable := w.check(subject, bundle.name+":unreadable")

		if bundle.err != nil {
			if unseen(bundle.err) {
				return blind("store verdicts", subject, bundle.name, bundle.err)
			}

			readable.Diverged(bundle.err.Error())

			continue
		}

		digests, err := subjectDigests(bundle.raw)
		if err != nil {
			readable.Diverged(err.Error())

			continue
		}

		for _, d := range digests {
			if seen[d] {
				continue
			}

			seen[d] = true

			ok, err := w.storeHasVSA(ctx, rel, d)
			if err != nil {
				return err
			}

			if c := w.check(subject, "vsa:"+d[:12]); !ok {
				c.Diverged("no verification summary in the attestation store for sha256:" + d)
			}
		}
	}

	if len(w.vsaFindings(subject)) == 0 {
		return nil
	}

	// The burned derivation (#378): only where the tag's own run
	// history shows a PUBLISHING failure, and only for vsa findings —
	// narrow and derived, never assertable by hand. Which workflows
	// publish is policy data: without it any failed run would excuse,
	// so one flaky unrelated workflow on a tag would mute a genuinely
	// missing verdict.
	failed, err := w.forge.FailedRuns(ctx, w.org, rel.at.Repo, rel.at.Tag)
	if err != nil {
		return fmt.Errorf("assert: run history of %s: %w", rel, err)
	}

	culprit, ok := w.burnedBy(failed)
	if !ok {
		return nil
	}

	for _, f := range w.vsaFindings(subject) {
		w.j.Except(report.Derived(subject, f,
			fmt.Sprintf("burned release: the %s run failed on %s (#378)", culprit, rel.at.Tag)))
	}

	return nil
}

// burnedBy reports which failed run burns the release, if any. With
// publishWorkflows declared only those names burn; without it any
// failure does, which is the bash's broader stance and is why the
// policy field exists.
func (w *evidenceWalk) burnedBy(failed []string) (string, bool) {
	for _, name := range failed {
		if len(w.pol.PublishWorkflows) == 0 {
			return name, true
		}

		if slices.Contains(w.pol.PublishWorkflows, name) {
			return name, true
		}
	}

	return "", false
}

func (w *evidenceWalk) vsaFindings(subject string) []string {
	var out []string

	for _, f := range w.j.Findings() {
		if f.Subject == subject && strings.HasPrefix(f.Assertion, "vsa:") {
			out = append(out, f.Assertion)
		}
	}

	return out
}

// storeHasVSA peeks the stored bundles for one digest for a VSA
// predicate type. Presence depth: the cryptographic judgment is the
// full-depth leg (#4), which reuses the verify engine.
func (w *evidenceWalk) storeHasVSA(ctx context.Context, rel *ReleaseView, digest string) (bool, error) {
	stored, err := rel.store.Bundles(ctx, rel.at.Slug(), digest)
	if err != nil {
		return false, fmt.Errorf("assert: store for sha256:%s: %w", digest, err)
	}

	for _, sb := range stored {
		line, err := jsonx.DecodeForeign[bundleLine](sb.Bundle)
		if err != nil || line.DSSEEnvelope == nil || line.DSSEEnvelope.Payload == nil {
			continue
		}

		stmt, err := decodeStatement(*line.DSSEEnvelope.Payload)
		if err != nil {
			continue
		}

		if stmt.PredicateType != nil && *stmt.PredicateType == vsa.PredicateType {
			return true, nil
		}
	}

	return false, nil
}

// subjectDigests reads every sha256 subject digest out of one bundle
// asset (JSONL: one Sigstore bundle per line).
func subjectDigests(raw []byte) ([]string, error) {
	var out []string

	err := eachStatement(raw, func(_ int, stmt *stmtSubjects) error {
		for _, s := range stmt.Subject {
			if d := s.Digest["sha256"]; hex64OnlyRE.MatchString(d) {
				out = append(out, d)
			}
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return out, nil
}

// eachStatement is the ONE reading of a bundle asset: every line a
// Sigstore bundle, every bundle a statement, handed to visit with its
// 1-based line. Two walks read these assets — the presence leg for the
// digests a verdict must cover, the deep leg for the subjects a
// registry holds — and two parsers of one format would let them
// disagree about what a bundle says.
func eachStatement(raw []byte, visit func(line int, stmt *stmtSubjects) error) error {
	lines := 0

	for line := range strings.SplitSeq(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}

		lines++

		decoded, err := jsonx.DecodeForeign[bundleLine]([]byte(line))
		if err != nil {
			return fmt.Errorf("bundle line %d: %w", lines, err)
		}

		if decoded.DSSEEnvelope == nil || decoded.DSSEEnvelope.Payload == nil {
			return fmt.Errorf("bundle line %d carries no DSSE payload", lines)
		}

		stmt, err := decodeStatement(*decoded.DSSEEnvelope.Payload)
		if err != nil {
			return fmt.Errorf("bundle line %d: %w", lines, err)
		}

		if err := visit(lines, stmt); err != nil {
			return err
		}
	}

	//mutants:equivalent conditional_binary 5 == <= lines are counted up from none
	if lines == 0 {
		return errors.New("the bundle asset is empty")
	}

	return nil
}

func decodeStatement(payloadB64 string) (*stmtSubjects, error) {
	stmtBytes, err := dsse.DecodeBase64(payloadB64)
	if err != nil {
		return nil, err
	}

	stmt, err := jsonx.DecodeForeign[stmtSubjects](stmtBytes)
	if err != nil {
		return nil, err
	}

	return stmt, nil
}

// check records one obligation this walk judged and returns the
// handle its divergence — if any — is reported through. Every
// obligation goes through here whether it holds or not: an excuse for
// a check this run never performed must never read as stale.
func (w *releaseWalk) check(subject, assertion string) report.Check {
	return w.j.Check(subject, assertion)
}

func anySuffix(items []string, suffix string) bool {
	for _, s := range items {
		if strings.HasSuffix(s, suffix) {
			return true
		}
	}

	return false
}

func anyPrefix(items []string, prefix string) bool {
	for _, s := range items {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}

	return false
}
