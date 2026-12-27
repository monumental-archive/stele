// Detection: establishing the catalogue's requirements from evidence.
//
// The ladder is DERIVED here, never asserted. A level holds when every
// requirement the specification places at it is established, and the
// scalar is the highest level whose rungs all hold. Nothing an
// organization writes down enters this file — there is no policy
// parameter, no target, no declared floor. Point it at a repository
// and it answers, and a stranger pointing at the same repository gets
// the same answer.
//
// A requirement with no registered detector is UNDETERMINED, and the
// report names it as unevaluated. That is a statement about this
// tool's coverage, not about the world, and it is the only honest
// thing to say: the alternative is a level that holds because nobody
// looked.

package level

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"

	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/verify"
)

// Outcome is one requirement's result, why, and how strongly.
type Outcome struct {
	Determination Determination
	Reason        string
	// Attested marks a requirement established by what the SCS or the
	// build platform RECORDED, rather than by something this tool
	// recomputed. Both are evidence — for the control requirements a
	// contemporaneous attestation is the only evidence that can exist,
	// because the configuration at that instant is unrecoverable — but
	// they are not the same strength, and a reader is owed the
	// difference. A level resting on attested requirements is only as
	// good as the identity that signed them, which the report names.
	Attested bool
}

// Established is the outcome for a requirement the evidence proves.
func Established(format string, args ...any) Outcome {
	return Outcome{Determination: Held, Reason: fmt.Sprintf(format, args...)}
}

// Contradicted is the outcome for a requirement the evidence refutes —
// the tool looked and the requirement does not hold.
func Contradicted(format string, args ...any) Outcome {
	return Outcome{Determination: Refuted, Reason: fmt.Sprintf(format, args...)}
}

// RecordHeld is the ONLY constructor for an outcome that holds on a
// subject-issued record. It demands the live half by signature: the
// forge's own current answer, and the predicate that says the live
// answer backs this record. A chain link is emitted and signed by the
// repository's own workflow, so a record about itself is a claim, and
// a detector that could hold on it alone would let any repository mint
// its own level — the defect this verb exists to refuse. There is no
// free-form attested constructor to fall back to; a future detector
// cannot reintroduce self-attestation without deleting this door.
//
// Disagreement between the record and the live answer is UNDETERMINED,
// not refutation: rules legitimately change between a revision landing
// and this run looking, so the mismatch impeaches the corroboration,
// not the repository.
func RecordHeld(live *LiveRules, backs func(*LiveRules) bool, record, held string, args ...any) Outcome {
	switch {
	case live == nil:
		return Unevaluated("%s, but the forge's own rules were not readable — a repository's record about"+
			" itself cannot corroborate itself", record)
	case !backs(live):
		return Unevaluated("%s, but the forge's effective rules do not show it enforced now — the record is"+
			" uncorroborated", record)
	}

	return Outcome{Determination: Held, Reason: fmt.Sprintf(held, args...), Attested: true}
}

// Unevaluated is the outcome when the evidence needed was not
// reachable in this run. Never a pass and never a failure.
func Unevaluated(format string, args ...any) Outcome {
	return Outcome{Determination: Undetermined, Reason: fmt.Sprintf(format, args...)}
}

// Detector establishes one requirement of the catalogue from evidence.
// Pure over its Evidence argument, so every branch is reachable from a
// table test with no repository, no forge and no network.
type Detector interface {
	// For is the catalogue ID this detector establishes.
	For() string
	// Detect reads the evidence and reports what it found.
	Detect(ev *Evidence) Outcome
}

// Subject is one artifact under judgment, with what verification
// recovered about it: the platform's own attested claims.
type Subject struct {
	Name string
	// Cert carries the signing certificate's claims. The build track
	// leans on these because they are the PLATFORM's statements about
	// its own execution, issued by its OIDC issuer and bound into a
	// certificate — evidence, not the tenant's word.
	Cert certificate.Extensions
	// BuildType is the provenance's declared buildType.
	BuildType string
	// ExternalParameterKeys are the keys its externalParameters carried.
	ExternalParameterKeys []string
	// UnrecognisedParameters are externalParameter keys outside the
	// buildType's published schema.
	UnrecognisedParameters []string
	// Verified reports whether the provenance signature verified.
	Verified bool
}

// PublishSurface is one place this run looked for a publish, and what
// it sought there and did not find.
//
// The KINDS of surface live in the caller, deliberately: this package
// judges what a publish produced and must not learn where publishes
// live, or the next surface anyone adds becomes an edit here. What
// arrives is a name a reader can go and look at, and a list of
// absences in the caller's own words.
type PublishSurface struct {
	// Name is how the surface names itself — enough to send a reader
	// to the same place this run looked.
	Name string
	// Missing is what was sought there and not found, one clause each.
	// Empty means the surface yielded a publish, and the artifacts it
	// yielded are among the subjects below.
	//
	// One clause per absence rather than one sentence for all of them,
	// because they are cleared one at a time: a reason that narrows as
	// a producer publishes more of its evidence tells them what is
	// left, and a single sentence would go on saying the same thing
	// until the last of them was fixed.
	Missing []string
}

// Reached reports whether this run found a publish on this surface.
func (s PublishSurface) Reached() bool { return len(s.Missing) == 0 }

// Evidence is everything one run fetched. A nil or empty field means
// "not reached", which detectors turn into UNDETERMINED rather than
// into a pass — the difference between looking and not looking is the
// whole point of the tri-state.
type Evidence struct {
	Owner, Repo string
	// Ref is the branch the source track measured, "" for a track that
	// measures none and where which one was not learned.
	Ref string

	// Measured is the source chain as the measurement walk found it,
	// nil when the walk did not complete. NoChain distinguishes
	// "walked and found none" — which the spec makes Source Level 0 —
	// from "could not walk".
	Measured *verify.Measured
	NoChain  bool

	// Revisions is the branch's history, newest first.
	Revisions []Revision

	// Live is the forge's OWN current statement of the controls
	// enforced on the measured branch, read from the platform's rules
	// API — the platform speaking about its own enforcement, not
	// anything the repository emitted. nil means the rules were not
	// readable, which is not the same as a forge that answered with no
	// rules.
	//
	// It exists because a chain link's recorded controls are written
	// and signed by the repository's own workflow identity: a record a
	// subject issues about itself cannot, alone, establish the controls
	// it names — that is self-attestation wearing a signature. The
	// forge's live answer is the independent half; the link's record is
	// the contemporaneous half; a control rung holds only where the two
	// agree.
	Live *LiveRules

	// Approvals counts the distinct trusted persons who agreed to the
	// change that produced each revision, keyed by revision. nil means
	// the change history was not read — which is UNDETERMINED, never a
	// count of zero: not asking and finding none are different facts.
	Approvals map[string]int

	// Subjects are the released artifacts and what verification
	// recovered about each.
	Subjects []Subject

	// SignerRunsTenantCode reports, for a signing workflow reached by
	// URI and commit, whether it executes any caller-controlled step.
	// nil when the check could not be performed.
	SignerRunsTenantCode func(uri, digest string) (bool, error)

	// PublishSurfaces are the places this run went looking for a
	// publish, and what it did not find at each. A repository publishes
	// where it publishes — on releases, on a rolling digest, on both,
	// on neither — and which of those a repository has is a fact about
	// it that the gather establishes and this package is merely told
	// (stele#249).
	//
	// It reaches no rung and it cannot: a surface with everything found
	// contributes subjects, which the detectors below judge, and a
	// surface with something missing contributes only the WORDS for an
	// unevaluated rung. Nothing here can hold or refute a requirement,
	// which is what keeps a declaration about where to look from ever
	// becoming a statement about what is true.
	PublishSurfaces []PublishSurface

	// Inventoried and Uninventoried split the published artifacts by
	// whether a published inventory covers them.
	Inventoried, Uninventoried []string
	// Scan is what scanning those inventories against a vulnerability
	// database came to.
	Scan Scan

	// IngestionIntervals maps each dependency to the interval between
	// its version being published upstream and this producer taking
	// it. Empty means no publication time was resolved.
	IngestionIntervals map[string]time.Duration

	// DependencySources maps each resolved dependency source the
	// release records to whether the producer controls that location.
	// nil means the sources were not read.
	DependencySources map[string]bool
	// UnrecognisedSources are locations whose ownership this run could
	// not establish — a host that is neither an ecosystem's default
	// registry nor inside the producer's own forge namespace. Refuting
	// on one would call a genuine private mirror upstream; holding on
	// one would take a stranger's host for the producer's.
	UnrecognisedSources []string

	// HistoryFetch is what fetching the source history saw, nil when
	// the run fetched none (stele#384). It reaches no rung: a remote
	// that ignored the commits-only filter served the same history,
	// only more of it, so the report counts it beside the verdict and
	// nothing judges it.
	HistoryFetch *HistoryFetch

	Now time.Time
}

// repository is what this evidence is about, as every report names it.
func (ev *Evidence) repository() string { return ev.Owner + "/" + ev.Repo }

// HistoryFetch is one history fetch, as the report counts it.
type HistoryFetch struct {
	// FilterIgnored reports that the remote ignored the commits-only
	// filter: the history is correct, the download was larger.
	FilterIgnored bool
}

// fetchFacts counts, beside the verdict, the fetches that served the
// measured histories and how many remotes ignored the filter — no
// fact at all when nothing was fetched.
func fetchFacts(members ...*Evidence) []report.Fact {
	fetched, ignored := false, 0

	for _, ev := range members {
		if ev.HistoryFetch == nil {
			continue
		}

		fetched = true

		if ev.HistoryFetch.FilterIgnored {
			ignored++
		}
	}

	if !fetched {
		return nil
	}

	return []report.Fact{{Name: "gitFilterIgnored", Value: strconv.Itoa(ignored)}}
}

// LiveRules is what the forge's rules API says is enforced on the
// branch right now. A rules read answers about NOW — that is exactly
// why the spec asks the SCS for contemporaneous records — but the
// branch tip IS now, so for the tip's controls the live answer is the
// one statement no tenant can forge.
type LiveRules struct {
	// Restrictive reports whether any effective rule restricts a
	// sensitive operation on the branch.
	Restrictive bool
	// ForcePushBlocked reports a non-fast-forward prohibition.
	ForcePushBlocked bool
	// RequiredApprovals is the reviews the forge demands before merge.
	RequiredApprovals int
}

// detectors is the registry, keyed by catalogue ID.
//
//nolint:gochecknoglobals // the registry is a constant; Go has no const map
var detectors = map[string]Detector{}

// register adds one detector, refusing a duplicate or an ID outside
// the catalogue: a detector for a requirement that does not exist
// establishes nothing, and would do it silently.
func register(d Detector) {
	if _, taken := detectors[d.For()]; taken {
		panic("level: two detectors registered for " + d.For())
	}

	if !inCatalogue(d.For()) {
		panic("level: detector registered for unknown requirement " + d.For())
	}

	detectors[d.For()] = d
}

func inCatalogue(id string) bool {
	for _, t := range []Track{TrackBuild, TrackSource, TrackDependency} {
		for _, r := range Requirements(t) {
			if r.ID == id {
				return true
			}
		}
	}

	return false
}

// RegisterForTest exposes the registry's refusals to a test in
// another package. Registration itself stays internal: detectors
// belong to this package, and a caller that could add one could add a
// requirement the catalogue does not carry.
func RegisterForTest(d Detector) { register(d) }

// Detected counts how many of one track's Requirements this build can
// establish. It exists so the gap between the catalogue and the
// detectors is a number anyone can read, rather than something a
// reader has to infer from UNDETERMINED rungs.
func Detected(t Track) int {
	detected := 0

	for _, r := range Requirements(t) {
		if _, ok := detectors[r.ID]; ok {
			detected++
		}
	}

	return detected
}

// Assess computes one track's level from evidence, and seals it.
//
// The ladder is built rung by rung from the catalogue: for each level,
// every requirement the spec places there must be established. This is
// the correct-by-construction part — a level cannot hold unless its
// requirements did, because the only way to record a rung is to
// evaluate them.
func Assess(t Track, ev *Evidence) *Assessment {
	lad := NewLadder(t)

	var (
		reasons    []report.Fact
		shortfalls []Shortfall
	)

	repo := ev.repository()

	for lvl := 1; lvl <= t.ceiling; lvl++ {
		reqs := RequirementsAt(t, lvl)
		if len(reqs) == 0 {
			lad.Unclaimed(lvl, "the specification places no requirement at this level")

			continue
		}

		held, outcomes := judgeLevel(reqs, ev)

		// A refuted requirement is NOT a finding. A level is an
		// at-least claim, and with no declaration in sight nothing has
		// diverged: the refutation is the boundary explanation — why
		// the next rung does not hold — and it belongs in the facts,
		// carrying the specification's words, which a reader is owed
		// wherever a level is not established. A level becomes a
		// finding only against a minimum the caller asked for (AtLeast).
		for _, o := range outcomes {
			class := string(o.out.Determination)
			if o.out.Attested {
				class = "HELD (attested)"
			}

			value := class + ": " + o.out.Reason
			if o.out.Determination == Refuted {
				value += " — the specification requires: " + o.req.Text
			}

			reasons = append(reasons, report.Fact{Name: o.req.ID, Value: value})

			//mutants:equivalent conditional_binary 7 != > every other determination sorts after HELD
			if o.out.Determination != Held {
				shortfalls = append(shortfalls, Shortfall{
					Subject: repo, Requirement: o.req, Determination: o.out.Determination, Reason: o.out.Reason,
				})
			}
		}

		switch held {
		case Held:
			lad.Hold(lvl, summarise(outcomes))
		case Refuted:
			lad.Refute(lvl, summarise(outcomes))
		case Undetermined, Unclaimed:
			lad.Blind(lvl, summarise(outcomes))
		}
	}

	subject := repo
	if ev.Ref != "" {
		subject += "@" + ev.Ref
	}

	return Seal(t, lad, &Inputs{
		Subject:          subject,
		InScope:          1,
		Determined:       1,
		PopulationDetail: "repository with a determinable ladder",
		Now:              ev.Now,
		ExtraFacts: append(append(reasons,
			report.Fact{Name: "requirementCoverage", Value: fmt.Sprintf("%d/%d", Detected(t), len(Requirements(t)))}),
			fetchFacts(ev)...),
		shortfalls: shortfalls,
	})
}

// levelOutcome pairs one requirement with what a detector found.
type levelOutcome struct {
	req Requirement
	out Outcome
}

// judgeLevel runs every detector for one level and folds the results.
// Refuted outranks Undetermined: evidence that contradicts a
// requirement settles the level, while evidence merely missing does
// not.
func judgeLevel(reqs []Requirement, ev *Evidence) (Determination, []levelOutcome) {
	out := make([]levelOutcome, 0, len(reqs))
	fold := Held

	for _, r := range reqs {
		got := Unevaluated("no detector in this build establishes %q — %s", r.ID, r.Evidence)
		if d, ok := detectors[r.ID]; ok {
			got = d.Detect(ev)
		}

		out = append(out, levelOutcome{req: r, out: got})

		if severity(got.Determination) > severity(fold) {
			fold = got.Determination
		}
	}

	slices.SortFunc(out, func(a, b levelOutcome) int { return cmp.Compare(a.req.ID, b.req.ID) })

	return fold, out
}

// summarise renders one level's outcomes as the rung's reason.
func summarise(outcomes []levelOutcome) string {
	var held, refuted, unevaluated []string

	attested := 0

	for _, o := range outcomes {
		switch o.out.Determination {
		case Held:
			held = append(held, o.req.ID)

			if o.out.Attested {
				attested++
			}
		case Refuted:
			refuted = append(refuted, o.req.ID)
		case Undetermined, Unclaimed:
			unevaluated = append(unevaluated, o.req.ID)
		}
	}

	msg := fmt.Sprintf("%d/%d requirement(s) established", len(held), len(outcomes))
	if attested > 0 {
		msg += fmt.Sprintf(" (%d on the SCS's own record)", attested)
	}

	if len(refuted) > 0 {
		msg += fmt.Sprintf("; contradicted: %v", refuted)
	}

	if len(unevaluated) > 0 {
		msg += fmt.Sprintf("; unevaluated: %v", unevaluated)
	}

	return msg
}

// populationDetail names what an --org population is made of. One
// constant, because the count and the two ways of failing to reach
// one must describe the same set.
const populationDetail = "repositories with a determinable ladder"

// Unenumerated seals the assessment a run that never learned its own
// population still owes. The cause travels IN the document, not only
// on a log: a CANNOT_JUDGE whose report says nothing about why cannot
// be told apart, by the machine reading it, from a population that
// really is empty — and "the credential died" and "nobody bears
// evidence here" are opposite facts a board must not merge.
func Unenumerated(t Track, subject string, cause error, now time.Time) *Assessment {
	lad := NewLadder(t)
	lad.Blind(1, "the population could not be enumerated, so nothing was measured")

	return Seal(t, lad, &Inputs{
		Subject: subject, InScope: 1, Determined: 0,
		PopulationDetail: populationDetail,
		Findings: []report.Finding{{
			Subject: subject, Assertion: "population", Detail: cause.Error(),
		}},
		Now: now,
	})
}

// AssessPopulation measures many repositories and folds them into one
// answer: what the population as a whole supports.
//
// A rung holds only where it holds for EVERY member. That is the only
// honest fold — an organization is not at a level because most of it
// is, and a claim made on behalf of a population is only as true as
// its weakest member. The report names that member, because "the org
// is level 2" without saying which repository held it there is a
// number nobody can act on.
//
// The members arrive already enumerated, and this package never asks
// where from. Which repositories BEAR evidence on a track is the
// organisation's own shape to state (stele#153) and the caller
// resolves it; which members are PERMITTED to fall short is a
// different question again, asked by a verb that compares evidence to
// a declaration, and deliberately not asked here. What reaches this
// function is a subject list, and every subject on it is judged the
// same way — no declaration reaches a rung, because none reaches this
// package at all.
//
// Unlooked names the population members the caller could not look at
// (stele#252). They are the same class of input as the members — a
// list of names, arriving already enumerated — and they reach no rung
// either: they are never judged, never folded, and cannot lift or
// lower anybody's level. What they do is size the population they
// belong to, so the report's own coverage law seals CANNOT_JUDGE over
// a fold that covered less than the whole. Dropping them instead
// would publish the fold of the members that happened to arrive as
// though it were the population's answer, which is the one reading a
// run that could not see everything must never produce.
func AssessPopulation(t Track, members []*Evidence, unlooked []string, now time.Time) *Assessment {
	if len(members) == 0 {
		lad := NewLadder(t)
		lad.Blind(1, "the population is empty, so there is nothing to measure")

		// InScope stays at one unanswerable question rather than
		// growing with the unlooked: this is already CANNOT_JUDGE over
		// a population of nobody, and the names are what a reader
		// needs from here.
		return Seal(t, lad, &Inputs{
			Subject: "(empty population)", InScope: 1, Determined: 0,
			PopulationDetail: populationDetail, ExtraFacts: unexercisedFacts(unlooked), Now: now,
		})
	}

	lad := NewLadder(t)

	var (
		findings   []report.Finding
		facts      []report.Fact
		determined int
		shortfalls []Shortfall
	)

	supports := make([]int, 0, len(members))

	// Seeded HELD and folded downward: a rung survives only if no
	// member weakens it. Seeding empty would let an unrecorded rung
	// read as its zero value, which is not a determination at all.
	perLevel := make(map[int]Determination, t.ceiling)
	for lvl := 1; lvl <= t.ceiling; lvl++ {
		perLevel[lvl] = Held
	}

	for _, ev := range members {
		one := Assess(t, ev)

		facts = append(facts, report.Fact{Name: "member:" + ev.repository(), Value: one.Level()})
		supports = append(supports, one.Supports())
		shortfalls = append(shortfalls, one.in.shortfalls...)
		findings = append(findings, one.Report().Findings()...)

		if one.Report().Verdict() != report.VerdictCannotJudge {
			determined++
		}

		for _, r := range one.Rungs() {
			if severity(r.Determination) > severity(perLevel[r.Level]) {
				perLevel[r.Level] = r.Determination
			}
		}
	}

	for lvl := 1; lvl <= t.ceiling; lvl++ {
		record(lad, lvl, perLevel[lvl], len(members))
	}

	weakest := members[slices.Index(supports, slices.Min(supports))]
	facts = slices.Concat(
		[]report.Fact{{Name: "weakest", Value: weakest.repository()}},
		facts, unexercisedFacts(unlooked), fetchFacts(members...),
	)

	return Seal(t, lad, &Inputs{
		Subject:          fmt.Sprintf("%d repositories", len(members)),
		InScope:          len(members) + len(unlooked),
		Determined:       determined,
		PopulationDetail: populationDetail,
		Findings:         findings,
		ExtraFacts:       facts,
		Now:              now,
		shortfalls:       shortfalls,
	})
}

// unexercisedFacts names each population member this run did not look
// at. Names, never a count: the count is already in the population,
// and a count cannot say which repository went unlooked-at.
func unexercisedFacts(unlooked []string) []report.Fact {
	out := make([]report.Fact, 0, len(unlooked))

	for _, name := range unlooked {
		out = append(out, report.Fact{
			Name:  "unexercised:" + name,
			Value: "in the population, not looked at by this run",
		})
	}

	return out
}

// record writes one folded rung, saying how many members it covers.
func record(lad *Ladder, lvl int, d Determination, members int) {
	switch d {
	case Held:
		lad.Hold(lvl, fmt.Sprintf("established for all %d repositories", members))
	case Refuted:
		lad.Refute(lvl, fmt.Sprintf("not established for every one of %d repositories", members))
	case Undetermined, Unclaimed:
		lad.Blind(lvl, fmt.Sprintf("could not be established for every one of %d repositories", members))
	}
}
