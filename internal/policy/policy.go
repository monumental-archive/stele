// Package policy holds the policy document's sections that `verify` and
// `emit` judge by — trust, build, source and slsaRootsOfTrust — and
// each section's own rules. The document they are sections of, and its
// one loader, are internal/policyfile's; docs/policy-schema.md defines
// it. Everything org-shaped lives in that file, zero org names in this
// code. Every must-be-present field is a pointer so absent and zero
// never conflate (the jsonx contract), and validation refuses nil
// explicitly: a policy field taken on faith would be a verdict input
// taken on faith.
package policy

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/monumental-archive/stele/internal/claims"
	"github.com/monumental-archive/stele/internal/placeholder"
)

// Policy is what the verify and emit engines are held to: the
// document's sections they read, and the issuer every signing identity
// they expect carries. internal/policyfile builds it from the one
// document; it is not itself a document, so it has no loader.
type Policy struct {
	// Issuer is the document's top-level issuer.
	Issuer *string
	Trust  *Trust
	Build  *Build
	Source *Source
	// SLSARootsOfTrust is the spec's own root-of-trust map: which
	// attesters this verifier vouches for, and up to which level per
	// track. It bounds what `verify` will ACCEPT; it is deliberately
	// not read by `stele level`, which measures rather than gates and
	// must not be handed the answer it is computing.
	SLSARootsOfTrust []RootOfTrust
}

// RootOfTrust is one attester and the maximum level per track this
// verifier trusts it to. The spec keys this map on the PAIR (signer
// key identity, attester id) — here the pair collapses to the
// attester id alone, because the engine already asserts the
// tautology the pair exists to prevent: a verdict's verifier.id must
// BE the identity whose certificate signed it (verify/vsa.go, the
// spec's step 4). Keying on a value that has been proven equal to
// the signing identity is keying on the signing identity.
type RootOfTrust struct {
	// AttesterID is the provenance's builder.id or the summary's
	// verifier.id — the role-neutral name for the same field.
	AttesterID *string `json:"attesterId"`
	// MaxLevels is one SLSA_<TRACK>_LEVEL_<N> per track, at most one
	// per track: a level implies every level below it, so two entries
	// for one track are a contradiction, not emphasis.
	MaxLevels []string `json:"maxLevels"`
}

// Trust names the roots of trust.
type Trust struct {
	Provenance *ProvenanceTrust `json:"provenance"`
	Verdict    *VerdictTrust    `json:"verdict"`
	Decision   *DecisionTrust   `json:"decision"`
}

// ProvenanceTrust is the identity build provenance verifies against.
// The commit-level pin is deliberately not here — it is derived from
// the consuming tree at invocation (docs/policy-schema.md).
type ProvenanceTrust struct {
	SignerWorkflow *placeholder.Repository `json:"signerWorkflow"`
}

// VerdictTrust is the identity VSAs verify against.
type VerdictTrust struct {
	VerifierWorkflow *placeholder.Repository `json:"verifierWorkflow"`
}

// DecisionTrust is the release-decision gate.
type DecisionTrust struct {
	SignerWorkflow     *placeholder.Repository `json:"signerWorkflow"`
	PredicateType      *string                 `json:"predicateType"`
	RequiredConclusion *string                 `json:"requiredConclusion"`
}

// Build carries the build-track expectations — all four of
// verifying-artifacts' comparisons are named here or in Trust.
type Build struct {
	BuildTypes map[string]BuildType `json:"buildTypes"`
	// Refs are the refs a release's build may run at, each a whole ref
	// once filled for the release. Where a project builds its releases is
	// an expectation the specification leaves to the verifier, so it is
	// declared and never derived from the tag.
	Refs []placeholder.Release `json:"refs"`
	// Artifacts are the OPTIONAL asset names the build claims, each a
	// path.Match pattern once filled for the release. Absent, it claims
	// every artifact the forge lists.
	Artifacts        []placeholder.Release `json:"artifacts,omitempty"`
	ResourceURI      *placeholder.Release  `json:"resourceUri"`
	SourceRepository *placeholder.Release  `json:"sourceRepository"`
	TargetLevel      *string               `json:"targetLevel"`
	// RunnerEnvironments are the runner environments a release's
	// provenance may carry, compared exactly as the certificate writes
	// them and never judged (stele#463): which values mean "hosted" is
	// the forge's vocabulary, so it is declared, not held in code.
	RunnerEnvironments []string    `json:"runnerEnvironments"`
	Enrichment         *Enrichment `json:"enrichment"`
}

// Enrichment is the OPTIONAL build-enrichment obligation: which
// resolved dependencies a signed enrichment claim must carry, and
// which it may. Absent means the org signs no enrichment and none is
// demanded; declared means a verdict is not proven until the claim
// beside it is. The two name lists are a CLOSED set — a claim naming
// anything outside them is refused, because a signed false dependency
// is worse than an omitted one.
type Enrichment struct {
	PredicateType *string  `json:"predicateType"`
	Required      []string `json:"required"`
	Permitted     []string `json:"permitted"`
}

// Requires reports whether name is one every enrichment claim must
// carry.
func (e *Enrichment) Requires(name string) bool { return slices.Contains(e.Required, name) }

// Permits reports whether name is in the CLOSED set an enrichment
// claim may carry: required ∪ permitted. The one definition the
// emitter writes to and the verifier judges against — two spellings of
// the set would drift into a claim one side signs and the other
// refuses.
func (e *Enrichment) Permits(name string) bool {
	return e.Requires(name) || slices.Contains(e.Permitted, name)
}

// BuildType is one accepted buildType's expectations. An empty key
// list rejects every externalParameter; allow-all is unrepresentable.
type BuildType struct {
	ExternalParameterKeys []string `json:"externalParameterKeys"`
}

// Source carries the source-track policy.
type Source struct {
	Identity *placeholder.Repository `json:"identity"`
	// LegacyIdentity is the OPTIONAL earlier source-signing identity a
	// chain may have been signed under before Identity (stele#389).
	// Absent, Identity is the only identity a link verifies under.
	LegacyIdentity          *LegacyIdentity         `json:"legacyIdentity,omitempty"`
	ProvenancePredicateType *string                 `json:"provenancePredicateType"`
	PropertyPrefix          *string                 `json:"propertyPrefix"`
	ResourceURI             *placeholder.Repository `json:"resourceUri"`
	ProtectedBranches       []ProtectedBranch       `json:"protectedBranches"`
	HealedContinuity        *bool                   `json:"healedContinuity"`
	UnderclaimLevel         *string                 `json:"underclaimLevel"`
	// Claims is the frozen control table: what makes each property
	// live. An obligation like every other section — absent means the
	// org does not derive claims with this tool. Declared, it is
	// cross-checked against RequiredProperties below.
	Claims *claims.Table `json:"claims,omitempty"`
}

// LegacyIdentity is the one earlier source-signing identity and the
// optional instant after which a link signed under it is refused. The
// rule that reads it — once a link is signed under the current
// identity no later link may go back — lives in the chain verifier
// (internal/verify), the one place every reader of the source
// identity goes through.
type LegacyIdentity struct {
	Identity *placeholder.Repository `json:"identity"`
	Until    *string                 `json:"until,omitempty"`

	// until is Until as Validate parsed it — one parse, at load.
	until time.Time
}

// UntilTime is the until instant Validate parsed; ok=false when none is
// declared. A value that never passed Validate carries the zero instant
// for a declared until, so every legacy signing is after it: a rule
// that skipped validation refuses, it never widens.
func (l *LegacyIdentity) UntilTime() (time.Time, bool) {
	return l.until, l.Until != nil
}

// Branch finds the protected branch a fully qualified ref names. A
// branch is its whole ref: refs/heads/release/1.x and
// refs/heads/hotfix/1.x are two branches. A ref no entry names is
// refused with the ones the policy declares.
func (s *Source) Branch(ref string) (*ProtectedBranch, error) {
	declared := make([]string, 0, len(s.ProtectedBranches))

	for i := range s.ProtectedBranches {
		b := &s.ProtectedBranches[i]
		if b.Ref() == ref {
			return b, nil
		}

		declared = append(declared, b.Ref())
	}

	return nil, fmt.Errorf("policy: %q is not a protected branch — source.protectedBranches declares %s",
		ref, strings.Join(declared, ", "))
}

// ProtectedBranch is one branch, where its ledger lives, its target
// level and the per-level claims that establish it.
type ProtectedBranch struct {
	Name *string `json:"name"`
	// NotesRef is the notes ref this branch's chain links live in. A
	// notes ref holds one note per commit and one commit can be on two
	// branches, so no two branches share one: a branch's ledger is
	// every link in its own ref, and nothing else.
	NotesRef    *string `json:"notesRef"`
	TargetLevel *string `json:"targetLevel"`
	// Levels declares, per level, what establishes it. The judge reads
	// this rather than fixing requirements to rungs in code: WHICH
	// level an organization's technical controls establish is that
	// organization's claim, and a tool that pinned it would make every
	// other shape unclaimable (CLAUDE.md's first rule).
	//
	// Levels the spec makes structurally judgeable from evidence this
	// tool already holds — a verifying source VSA, continuous coverage
	// — are judged from that evidence and need no entry here. A level
	// with no entry and no structural judgment is UNCLAIMED: the
	// policy said nothing, which is not the same as the judge deciding
	// nobody could.
	Levels []LevelClaim `json:"levels"`
	// LegacyLeaves are the OPTIONAL links of this branch's ledger that
	// its pointers do not reach and that are accepted all the same.
	LegacyLeaves []LegacyLeaf `json:"legacyLeaves,omitempty"`
}

// Ref is the branch's fully qualified ref.
func (b *ProtectedBranch) Ref() string { return "refs/heads/" + *b.Name }

// LevelClaim is one level an organization claims, and the properties
// that establish it at that level.
type LevelClaim struct {
	Level              *string            `json:"level"`
	RequiredProperties []RequiredProperty `json:"requiredProperties"`
}

// RequiredProperty is one control property and its continuity start.
type RequiredProperty struct {
	Name  *string `json:"name"`
	Since *string `json:"since"`
	// Evaluator optionally names the built-in that PROVES this
	// property from evidence anyone holds, rather than accepting the
	// SCS's signed claim at face value. The name vocabulary belongs
	// to internal/level, which refuses an unknown one at use: this
	// package would have to import the judge to check it here, and a
	// policy that imports its consumer is a cycle.
	Evaluator *string `json:"evaluator,omitempty"`
}

// LegacyLeaf is one member of its branch's ledger accepted as known
// history. The revision is the full 40-hex identifier — an exception to
// a cryptographic walk is itself named cryptographically.
type LegacyLeaf struct {
	Repository *string `json:"repository"`
	Revision   *string `json:"revision"`
	Reason     *string `json:"reason"`
}

var (
	levelRE      = regexp.MustCompile(`^SLSA_[A-Z]+_LEVEL_\d+$`)
	levelParseRE = regexp.MustCompile(`^SLSA_([A-Z]+)_LEVEL_(\d+)$`)
	revisionRE   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// notesRefRE is one whole ref: it reaches git as a refspec half, so
	// a wildcard, a colon or a space would name something else.
	notesRefRE = regexp.MustCompile(`^refs/[^*: ]+$`)
	// buildRefRE is one whole branch or tag ref.
	buildRefRE = regexp.MustCompile(`^refs/(heads|tags)/[^*: ]+$`)
	repoRE     = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)
	// workflowRE is owner/repo/path-to-workflow — the identity shape
	// every root of trust names.
	workflowRE = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+\.ya?ml$`)
)

// MaxLevel reports the maximum level the policy trusts one attester
// to on one track, and whether the attester is in the map at all.
// Absence is an ANSWER — the spec's step 1 defaults an unmapped
// attester to the track's floor — so the caller distinguishes the two
// and never conflates "trusted to zero" with "not declared".
func (p *Policy) MaxLevel(attesterID, track string) (int, bool) {
	for _, r := range p.SLSARootsOfTrust {
		if r.AttesterID != nil && *r.AttesterID == attesterID {
			return r.TrustedTo(track)
		}
	}

	return 0, false
}

// ParseLevel splits a SlsaResult level value into its track and
// number. The UNEVALUATED and FAILED values are deliberately not
// levels: they are answers about the absence of one.
//
//nolint:nonamedreturns // the results are three unrelated values; naming them IS the doc
func ParseLevel(s string) (track string, n int, ok bool) {
	m := levelParseRE.FindStringSubmatch(s)
	if m == nil {
		return "", 0, false
	}

	num, err := strconv.Atoi(m[2])
	if err != nil {
		return "", 0, false
	}

	return m[1], num, true
}

// Validate holds every declared section to its own rules. It follows
// the universality principle (#79/#82): obligations are declared;
// identities are roles; only provenance is intrinsic. Every section but
// trust is an obligation an org declares when it builds the mechanism:
// absent means the obligation does not exist; declared means every
// field of it, validated strictly. The verbs refuse at USE when the
// section they need is undeclared. A rule that spans two sections is
// the document's (internal/policyfile), never this method's.
func (p *Policy) Validate() error {
	if err := p.validateTrust(); err != nil {
		return err
	}

	if err := p.validateRoots(); err != nil {
		return err
	}

	if p.Build != nil {
		if err := p.validateBuild(); err != nil {
			return err
		}
	}

	if p.Source != nil {
		return p.validateSource()
	}

	return nil
}

// validateRoots validates the OPTIONAL root-of-trust map. Declared
// means every field, strictly: an attester named without a level, or
// a track claimed twice, is a map that cannot answer the one question
// it exists to answer.
func (p *Policy) validateRoots() error {
	seenAttester := map[string]bool{}

	for i, r := range p.SLSARootsOfTrust {
		if r.AttesterID == nil || !strings.HasPrefix(*r.AttesterID, "https://") {
			return fmt.Errorf("slsaRootsOfTrust[%d].attesterId must be present and an https URI", i)
		}

		if seenAttester[*r.AttesterID] {
			return fmt.Errorf(
				"slsaRootsOfTrust[%d] names attester %s twice — two entries for one attester are two answers",
				i, *r.AttesterID,
			)
		}

		seenAttester[*r.AttesterID] = true

		if len(r.MaxLevels) == 0 {
			return fmt.Errorf(
				"slsaRootsOfTrust[%d].maxLevels is absent or empty — an attester trusted to nothing is not a root of trust", i,
			)
		}

		tracks := map[string]bool{}

		for j, l := range r.MaxLevels {
			track, _, ok := ParseLevel(l)
			if !ok {
				return fmt.Errorf("slsaRootsOfTrust[%d].maxLevels[%d] must be SLSA_<TRACK>_LEVEL_<N>", i, j)
			}

			if tracks[track] {
				return fmt.Errorf(
					"slsaRootsOfTrust[%d].maxLevels claims track %s more than once — a level implies those below it",
					i, track,
				)
			}

			tracks[track] = true
		}
	}

	return nil
}

// TrustedTo reports this attester's maximum level on one track, and
// whether it declares the track at all.
func (r RootOfTrust) TrustedTo(track string) (int, bool) {
	for _, l := range r.MaxLevels {
		if t, n, ok := ParseLevel(l); ok && t == track {
			return n, true
		}
	}

	return 0, false
}

func (p *Policy) validateTrust() error {
	if p.Trust == nil {
		return errors.New("trust is absent")
	}

	if p.Trust.Provenance == nil {
		return errors.New("trust.provenance is absent — provenance is the one intrinsic obligation")
	}

	if err := workflowField("trust.provenance.signerWorkflow", p.Trust.Provenance.SignerWorkflow); err != nil {
		return err
	}

	if err := p.validateVerdict(); err != nil {
		return err
	}

	return p.validateDecision()
}

// validateVerdict validates the OPTIONAL verdict section: an adopter
// who never emits VSAs cannot be forced to name a verifier. Declared
// means every field, strictly.
func (p *Policy) validateVerdict() error {
	if p.Trust.Verdict == nil {
		return nil
	}

	return workflowField("trust.verdict.verifierWorkflow", p.Trust.Verdict.VerifierWorkflow)
}

// validateDecision validates the OPTIONAL decision section — a
// release decision is an obligation an org declares, not a
// precondition of using the verifier.
func (p *Policy) validateDecision() error {
	if p.Trust.Decision == nil {
		return nil
	}

	if err := workflowField("trust.decision.signerWorkflow", p.Trust.Decision.SignerWorkflow); err != nil {
		return err
	}

	if p.Trust.Decision.PredicateType == nil || !strings.HasPrefix(*p.Trust.Decision.PredicateType, "https://") {
		return errors.New("trust.decision.predicateType must be present and an https URI")
	}

	if blank(p.Trust.Decision.RequiredConclusion) {
		return errors.New("trust.decision.requiredConclusion is absent or empty")
	}

	return nil
}

func (p *Policy) validateBuild() error {
	if len(p.Build.BuildTypes) == 0 {
		return errors.New("build.buildTypes is absent or empty — a verifier accepting no buildType verifies nothing")
	}

	for uri, bt := range p.Build.BuildTypes {
		if !strings.HasPrefix(uri, "https://") {
			return fmt.Errorf("build.buildTypes key %q is not an https URI", uri)
		}

		// nil and empty are different answers here: empty is the
		// explicit reject-all, nil is a question never answered.
		if bt.ExternalParameterKeys == nil {
			return fmt.Errorf("build.buildTypes[%q].externalParameterKeys is absent", uri)
		}
	}

	if err := buildRefs(p.Build.Refs); err != nil {
		return err
	}

	if err := buildArtifacts(p.Build.Artifacts); err != nil {
		return err
	}

	if err := releaseField("build.resourceUri", p.Build.ResourceURI); err != nil {
		return err
	}

	if err := releaseField("build.sourceRepository", p.Build.SourceRepository); err != nil {
		return err
	}

	if err := levelField("build.targetLevel", p.Build.TargetLevel); err != nil {
		return err
	}

	if err := runnerEnvironments(p.Build.RunnerEnvironments); err != nil {
		return err
	}

	return p.validateEnrichment()
}

// buildRefs validates where the releases are built: at least one ref,
// each a whole branch or tag ref once filled, and none stated twice. A
// certificate is held to an entry whole, so an entry that could match
// more than the one ref it names is refused.
func buildRefs(refs []placeholder.Release) error {
	switch {
	case refs == nil:
		return errors.New("build.refs is absent — the refs a release may be built at are declared, never derived")
	case len(refs) == 0:
		return errors.New("build.refs is empty — a policy admitting no build ref admits no release")
	}

	for i, r := range refs {
		field := fmt.Sprintf("build.refs[%d]", i)

		if err := r.Check(field); err != nil {
			return err
		}

		if !buildRefRE.MatchString(standIn(r)) {
			return fmt.Errorf("%s must be a full ref under refs/heads/ or refs/tags/, with no wildcard", field)
		}

		if slices.Contains(refs[:i], r) {
			return fmt.Errorf("%s is stated twice — one ref, one entry", field)
		}
	}

	return nil
}

// standIn fills a release's template with a well-formed stand-in, so a
// check of its shape judges the template's own syntax, not the
// placeholders.
func standIn(r placeholder.Release) string { return r.For("o", "r", "v1", "1") }

// buildArtifacts validates the OPTIONAL claim on a release's files: each
// entry a pattern over one asset name, and none stated twice. A filled
// placeholder adds nothing to the pattern: git allows none of its
// characters in a ref, and the forge none in a repository's name.
func buildArtifacts(names []placeholder.Release) error {
	if names == nil {
		return nil
	}

	if len(names) == 0 {
		return errors.New("build.artifacts is empty — a build claiming no file of its release claims nothing;" +
			" leave it out to claim every artifact the forge lists")
	}

	for i, n := range names {
		field := fmt.Sprintf("build.artifacts[%d]", i)

		if err := n.Check(field); err != nil {
			return err
		}

		pattern := standIn(n)

		if strings.Contains(pattern, "/") {
			return fmt.Errorf("%s holds a / — it names assets, and no asset's name has one", field)
		}

		//mutants:equivalent string_literal 36 "" "mutated" a malformed pattern is refused whatever name it is tried on
		if _, err := path.Match(pattern, ""); err != nil {
			return fmt.Errorf("%s is not a pattern: %w", field, err)
		}

		if slices.Contains(names[:i], n) {
			return fmt.Errorf("%s is stated twice — one pattern, one entry", field)
		}
	}

	return nil
}

// runnerEnvironments validates the declared runner stance: present, and
// naming at least one environment, none of them empty. Absent and
// empty are different mistakes and are refused apart; an empty entry
// would admit a certificate that states no runner environment at all.
func runnerEnvironments(envs []string) error {
	switch {
	case envs == nil:
		return errors.New("build.runnerEnvironments is absent — the runner stance is declared, never defaulted")
	case len(envs) == 0:
		return errors.New("build.runnerEnvironments is empty — a policy admitting no runner environment" +
			" admits no release")
	}

	if i := slices.Index(envs, ""); i >= 0 {
		return fmt.Errorf("build.runnerEnvironments[%d] is empty — a certificate stating no runner"+
			" environment is not one this list can name", i)
	}

	return nil
}

// validateEnrichment validates the OPTIONAL enrichment section. That
// it needs trust.verdict beside it is the document's rule.
func (p *Policy) validateEnrichment() error {
	e := p.Build.Enrichment
	if e == nil {
		return nil
	}

	if e.PredicateType == nil || !strings.HasPrefix(*e.PredicateType, "https://") {
		return errors.New("build.enrichment.predicateType must be present and an https URI")
	}

	// An obligation requiring nothing would let an enrichment
	// claiming nothing pass, which is the decoration this section
	// exists to end.
	if len(e.Required) == 0 {
		return errors.New(
			"build.enrichment.required is absent or empty — an obligation requiring nothing is not an obligation",
		)
	}

	seen := map[string]bool{}

	for _, list := range [][]string{e.Required, e.Permitted} {
		for _, name := range list {
			switch {
			case name == "":
				return errors.New("build.enrichment names an empty dependency name")
			case seen[name]:
				return fmt.Errorf(
					"build.enrichment names %q twice — required and permitted are one closed set, and a name is in it once",
					name,
				)
			}

			seen[name] = true
		}
	}

	return nil
}

func (p *Policy) validateSource() error {
	s := p.Source

	if err := sourceField("source.identity", s.Identity); err != nil {
		return err
	}

	if err := validateLegacyIdentity(s); err != nil {
		return err
	}

	if s.ProvenancePredicateType == nil || !strings.HasPrefix(*s.ProvenancePredicateType, "https://") {
		return errors.New("source.provenancePredicateType must be present and an https URI")
	}

	if blank(s.PropertyPrefix) {
		return errors.New("source.propertyPrefix is absent or empty")
	}

	if err := sourceField("source.resourceUri", s.ResourceURI); err != nil {
		return err
	}

	if len(s.ProtectedBranches) == 0 {
		return errors.New("source.protectedBranches is absent or empty — a source policy protecting nothing polices nothing")
	}

	for i, b := range s.ProtectedBranches {
		if err := p.validateBranch(i, b); err != nil {
			return err
		}
	}

	if err := validateLedgers(s.ProtectedBranches); err != nil {
		return err
	}

	if err := p.validateClaims(); err != nil {
		return err
	}

	if s.HealedContinuity == nil {
		return errors.New("source.healedContinuity is absent — the stance is declared, never defaulted")
	}

	return levelField("source.underclaimLevel", s.UnderclaimLevel)
}

// validateLedgers holds the branches to one entry and one ledger each.
// Two entries for one branch leave the second read by nothing, and two
// branches in one notes ref cannot both hold a link on a commit they
// share.
func validateLedgers(branches []ProtectedBranch) error {
	named, ledgers := map[string]bool{}, map[string]bool{}

	for i, b := range branches {
		if named[*b.Name] {
			return fmt.Errorf("source.protectedBranches[%d] names %q twice — one branch, one entry", i, *b.Name)
		}

		if ledgers[*b.NotesRef] {
			return fmt.Errorf("source.protectedBranches[%d] names notesRef %q twice — each branch keeps its ledger in"+
				" its own notes ref", i, *b.NotesRef)
		}

		named[*b.Name], ledgers[*b.NotesRef] = true, true
	}

	return nil
}

// validateLegacyIdentity holds the optional earlier signing identity.
// Absent is valid and changes nothing; declared, it must name a
// different identity (one equal to the current identity would make
// the change a no-op that reads as a migration) and an until, when
// present, must be an RFC 3339 instant.
func validateLegacyIdentity(s *Source) error {
	l := s.LegacyIdentity
	if l == nil {
		return nil
	}

	if err := sourceField("source.legacyIdentity.identity", l.Identity); err != nil {
		return err
	}

	if *l.Identity == *s.Identity {
		return errors.New(
			"source.legacyIdentity.identity is source.identity — a change to the same signer changes nothing",
		)
	}

	if l.Until != nil {
		at, err := time.Parse(time.RFC3339, *l.Until)
		if err != nil {
			return fmt.Errorf("source.legacyIdentity.until %q is not an RFC 3339 instant", *l.Until)
		}

		l.until = at
	}

	return nil
}

// validateClaims holds the control table and the cross-check that is
// this section's reason for existing. A property a branch REQUIRES
// but the table cannot derive is unclaimable, so that branch can
// never reach its target level — a permanent silent under-claim,
// discoverable today only by reading the policy, the org's docs and a
// shell script together. Here it refuses at load.
//
// The converse is deliberately allowed: a property may be derived
// without being required. Claiming more than the target needs is
// honest, and an org tightening its policy should not have to
// choreograph two files in one commit.
func (p *Policy) validateClaims() error {
	table := p.Source.Claims
	if table == nil {
		return nil
	}

	if err := table.Validate(); err != nil {
		return fmt.Errorf("source.%w", err)
	}

	for i, b := range p.Source.ProtectedBranches {
		for j, lc := range b.Levels {
			for k, rp := range lc.RequiredProperties {
				if !table.Declares(*rp.Name) {
					return fmt.Errorf(
						"source.protectedBranches[%d].levels[%d].requiredProperties[%d] requires %q, which"+
							" source.claims does not declare — the branch could never reach %s",
						i, j, k, *rp.Name, *lc.Level,
					)
				}
			}
		}
	}

	return nil
}

func (p *Policy) validateBranch(i int, b ProtectedBranch) error {
	if blank(b.Name) {
		return fmt.Errorf("source.protectedBranches[%d].name is absent or empty", i)
	}

	if b.NotesRef == nil || !notesRefRE.MatchString(*b.NotesRef) {
		return fmt.Errorf("source.protectedBranches[%d].notesRef must be present and fully qualified"+
			" (refs/...), with no wildcard", i)
	}

	if err := levelField(fmt.Sprintf("source.protectedBranches[%d].targetLevel", i), b.TargetLevel); err != nil {
		return err
	}

	if len(b.Levels) == 0 {
		return fmt.Errorf(
			"source.protectedBranches[%d].levels is absent or empty"+
				" — a level established by nothing is claimed by anything", i,
		)
	}

	field := fmt.Sprintf("source.protectedBranches[%d]", i)

	if err := validateLegacyLeaves(field, b.LegacyLeaves); err != nil {
		return err
	}

	return validateLevelClaims(field, b.Levels, p.Source.PropertyPrefix)
}

// validateLegacyLeaves holds each leaf of one branch to a repository, a
// whole revision and a reason.
func validateLegacyLeaves(field string, leaves []LegacyLeaf) error {
	for i, l := range leaves {
		if l.Repository == nil || !repoRE.MatchString(*l.Repository) {
			return fmt.Errorf("%s.legacyLeaves[%d].repository must be owner/repo", field, i)
		}

		if l.Revision == nil || !revisionRE.MatchString(*l.Revision) {
			return fmt.Errorf("%s.legacyLeaves[%d].revision must be the full 40-hex identifier", field, i)
		}

		if blank(l.Reason) {
			return fmt.Errorf("%s.legacyLeaves[%d].reason is absent or empty — a silent exception is silence", field, i)
		}
	}

	return nil
}

// validateLevelClaims validates one track's per-level claims. prefix
// is the property namespace when the track enforces one (the source
// track's SCS-enforced ORG_SOURCE_ rule); nil where no namespace is
// specified, because a namespace is a track's rule and not this
// validator's opinion.
func validateLevelClaims(field string, levels []LevelClaim, prefix *string) error {
	seen := map[string]bool{}

	for i, lc := range levels {
		if err := levelField(fmt.Sprintf("%s.levels[%d].level", field, i), lc.Level); err != nil {
			return err
		}

		if seen[*lc.Level] {
			return fmt.Errorf("%s.levels declares %s more than once — one level, one claim", field, *lc.Level)
		}

		seen[*lc.Level] = true

		if len(lc.RequiredProperties) == 0 {
			return fmt.Errorf(
				"%s.levels[%d].requiredProperties is absent or empty"+
					" — a level required by nothing is claimed by anything", field, i,
			)
		}

		for j, rp := range lc.RequiredProperties {
			where := fmt.Sprintf("%s.levels[%d].requiredProperties[%d]", field, i, j)

			if blank(rp.Name) {
				return fmt.Errorf("%s.name is absent or empty", where)
			}

			if prefix != nil && !strings.HasPrefix(*rp.Name, *prefix) {
				return fmt.Errorf("%s.name must carry the property prefix", where)
			}

			if rp.Since == nil {
				return fmt.Errorf("%s.since is absent", where)
			}

			if _, err := time.Parse(time.RFC3339, *rp.Since); err != nil {
				return fmt.Errorf("%s.since is not RFC 3339: %w", where, err)
			}
		}
	}

	return nil
}

// blank reports whether a string field is absent or empty.
func blank(v *string) bool {
	return v == nil || *v == ""
}

// workflowField refuses an absent or malformed workflow identity.
// The identity is a ROLE (#82): `{owner}` and `{repo}` are accepted
// so "each repository signs for itself" is expressible — a
// self-attesting repository's certificate names its own workflow.
// Only those two placeholders: a workflow path templated on tag or
// version would move the identity per release, which is not a role
// but a wildcard.
func workflowField(name string, v *placeholder.Repository) error {
	if v == nil {
		return fmt.Errorf("%s must be present and owner/repo/path-to-workflow", name)
	}

	if err := v.Check(name); err != nil {
		return err
	}

	// Filled with a well-formed stand-in, so the shape check judges the
	// template's own syntax, not the placeholders.
	if !workflowRE.MatchString(v.For("o", "r")) {
		return fmt.Errorf("%s must be present and owner/repo/path-to-workflow", name)
	}

	return nil
}

// levelField refuses an absent or malformed SLSA level.
func levelField(name string, v *string) error {
	if v == nil || !levelRE.MatchString(*v) {
		return fmt.Errorf("%s must be present and SLSA_<TRACK>_LEVEL_<N>", name)
	}

	return nil
}

// releaseField refuses an absent template or one no release can fill.
func releaseField(name string, v *placeholder.Release) error {
	if v == nil || *v == (placeholder.Release{}) {
		return fmt.Errorf("%s is absent or empty", name)
	}

	return v.Check(name)
}

// sourceField refuses an absent source-section template or one a
// repository alone cannot fill: a chain belongs to a branch and its
// links are signed per commit, before any tag exists, so nothing that
// reads one has a tag or a version to fill in.
func sourceField(name string, v *placeholder.Repository) error {
	if v == nil || *v == (placeholder.Repository{}) {
		return fmt.Errorf("%s is absent or empty", name)
	}

	return v.Check(name)
}
