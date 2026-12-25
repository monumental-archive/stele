// The evidence walk: nothing ships unattested. For every non-draft
// release of every repository in the population, the classes the
// release DECLARED (its contract) resolve through the policy into
// required assets, and — where the contract says verdicts are
// store-resident — every subject the attached bundles cover must
// carry a VSA in the attestation store: a verdict over exactly what
// the evidence covers, with no second derivation of the subject set.
//
// The three report-not-fail categories are typed, not interchangeable
// (the report package's exception law): legacy releases (no contract
// at the tag) owe nothing and are recorded as a fact; debt is a
// human-declared exception parsed from a committed file; burned is
// DERIVED here from run history and only ever excuses vsa findings —
// a verdict missing from a release that published cleanly stays red.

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
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/placeholder"
	"github.com/monumental-archive/stele/internal/population"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/vsa"
)

var hex64OnlyRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Evidence walks the population's releases and seals the
// completeness verdict. The journal arrives carrying the committed
// file's declared exceptions and leaves carrying every check this
// walk performed; burned exceptions are derived into it as the walk
// derives them. runFacts are the caller's facts about the run itself
// — the trust material it held, which the walk cannot know and the
// document must record.
func Evidence(
	ctx context.Context, pol *Policy, pop *population.Set, forge gh.Forge, src ContractSource, att Attestor,
	j *report.Journal, pinFiles map[string][]byte, full *FullDepth, log Logf, runFacts ...report.Fact,
) (*report.Report, error) {
	e, err := pol.EvidenceSection()
	if err != nil {
		return nil, fmt.Errorf("assert: %w", err)
	}

	repos, err := EvidenceSubjects.Enumerate(pop)
	if err != nil {
		return nil, err
	}

	w := &evidenceWalk{
		pol: e, tags: pol.Tags, signer: pol.ProvenanceSigner, org: pop.Owner(), subject: pop.Subject(),
		forge: forge, src: src, attestor: att, full: full, j: j, log: log,
	}

	if full != nil {
		roots := full.PinRoots
		roots.Publish = e.Publish
		w.roots = &roots
	}

	for _, repo := range repos {
		if err := w.repo(ctx, repo); err != nil {
			return nil, err
		}

		if err := w.continuous(ctx, repo); err != nil {
			return nil, err
		}

		if err := w.baseImagesInRepo(ctx, repo); err != nil {
			return nil, err
		}
	}

	if err := w.baseImagesInCheckout(ctx, pinFiles); err != nil {
		return nil, err
	}

	facts := append(append([]report.Fact{}, runFacts...),
		report.Fact{Name: "releasesChecked", Value: strconv.Itoa(w.checked)})
	//mutants:equivalent conditional_binary 5 > != a length is never below zero
	if len(w.legacy) > 0 {
		facts = append(facts, report.Fact{Name: "legacyReleases", Value: strings.Join(w.legacy, " ")})
	}

	covered := report.PopulationFromListing(w.checked, "subjects with a declared evidence contract")

	return report.Seal("assert evidence", w.subject, covered, j,
		report.NoCanary(), report.NoJudgedSet(), facts...), nil
}

type evidenceWalk struct {
	pol  *EvidencePolicy
	tags *TagsPolicy
	// signer is the provenance signer a rolling image is held to.
	signer   *placeholder.Repository
	org      string
	subject  string
	forge    gh.Forge
	src      ContractSource
	attestor Attestor
	full     *FullDepth
	// roots are full depth's pin roots with this policy's release
	// workflow, nil at presence depth.
	roots   *PinRoots
	j       *report.Journal
	log     Logf
	checked int
	legacy  []string
}

func (w *evidenceWalk) repo(ctx context.Context, repo string) error {
	tags, err := w.forge.ReleaseTags(ctx, w.org, repo)
	if err != nil {
		return fmt.Errorf("assert: releases of %s/%s: %w", w.org, repo, err)
	}

	for _, tag := range tags {
		if err := w.release(ctx, repo, tag); err != nil {
			return err
		}
	}

	return nil
}

func (w *evidenceWalk) release(ctx context.Context, repo, tag string) error {
	rel := NewReleaseView(w.forge, w.org, repo, tag)
	subject := rel.subject()

	contract, ok, err := w.src.Contract(ctx, rel)
	if err != nil {
		return err
	}

	if !ok {
		// No source speaks for this release: it predates the
		// machinery, and the obligation starts when the machinery
		// does. Recorded, never failed — and never excusable by hand:
		// this category is derived from the tag's own tree.
		w.legacy = append(w.legacy, subject)

		return nil
	}

	assets, err := rel.Assets(ctx)
	if err != nil {
		return fmt.Errorf("assert: assets of %s: %w", rel, err)
	}

	w.checked++
	w.log("assert: evidence: %s (%s)", subject, contract.Origin)

	have := map[string]bool{}
	for _, a := range assets {
		have[a] = true
	}

	bundles := w.requiredAssets(subject, contract, assets, have)
	sourceVerdict := w.sourceVerdictPresent(rel, contract, have)

	if contract.StoreVSA {
		if err := w.storeVerdicts(ctx, rel, rel.classBundles(ctx, bundles)); err != nil {
			return err
		}
	}

	if w.full != nil {
		if err := w.fullDepth(ctx, rel, contract, bundles); err != nil {
			return err
		}

		return w.sourceVerdictDeep(ctx, rel, sourceVerdict)
	}

	return nil
}

// sourceVerdictPresent judges the source-verdict obligation at
// presence depth (stele#391) and reports whether the asset is there
// to be verified. Owed only where both answers say so: the machinery
// version is at or past the epoch, and the tags section says this
// repository signs this tag — a tag nobody signed cannot be bound by
// a verdict, so a repository declared unsigned, or a tag before its
// repository's signing epoch, owes none.
func (w *evidenceWalk) sourceVerdictPresent(rel *ReleaseView, contract *Contract, have map[string]bool) bool {
	subject := rel.subject()

	if duty := SourceVerdictOwed(w.pol, w.tags, rel.at.Repo, rel.at.Tag, contract.MachineryVersion); !duty.Owed {
		if w.pol.SourceVerdictFromVersion != nil {
			w.log("assert: evidence: %s owes no source verdict — %s", subject, duty.Why)
		}

		return false
	}

	asset := *w.pol.SourceVerdictBundle
	if c := w.check(subject, asset); !have[asset] {
		c.Diverged("the source verdict for the tag is absent — owed from machinery " +
			*w.pol.SourceVerdictFromVersion)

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

		for _, prefix := range cp.owedPrefixes(contract.MachineryVersion) {
			if c := w.check(subject, prefix); !anyPrefix(assets, prefix) {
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
// order: each declared class's bundles, and its legacy verdict bundles
// where verdicts predate the store. A class the policy does not define
// owes nothing here — the walk records it as its own finding.
func (e *EvidencePolicy) owedBundles(contract *Contract) []string {
	var required []string

	for _, class := range contract.Classes {
		cp := e.Classes[class]
		required = append(required, cp.Bundles...)

		if !contract.StoreVSA {
			required = append(required, cp.LegacyVSABundles...)
		}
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

	//mutants:equivalent conditional_binary 5 == <= a length is never below zero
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
		//mutants:equivalent conditional_binary 6 == <= a length is never below zero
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
		//mutants:equivalent conditional_binary 6 == <= no string sorts before the empty one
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
func (w *evidenceWalk) check(subject, assertion string) report.Check {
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
