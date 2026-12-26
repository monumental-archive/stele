// Package levelcmd is the level verb: point it at a repository and it
// answers.
//
// One required flag, and it names the subject: --repo owner/name, on
// one track or, with none named, on every one. No clone, no policy, no
// trusted root, no evidence-layout declaration. Every one of those was
// a thing this tool can find out for itself, and requiring them made a
// universal judge into something you configure before it will speak.
//
// --org takes one optional declaration and it is worth stating what
// it can and cannot do. A population declaration decides WHO IS
// ASKED; it can never touch what the answer is (stele#153). Being
// outside the population means a track was never measured for that
// repository — no cell, no number, no finding — which is a different
// claim from a measured shortfall, and the declaration has no
// vocabulary for the second. There is still no route from anything an
// organisation writes down to a rung: internal/level imports no
// policy, this file filters the SUBJECT LIST before any evidence is
// gathered, and a repository that is asked is judged on what the
// platform says about it and nothing else.
//
// What is left here is fetching. Nothing in this file judges: it
// gathers what the forge and the attestation store will give up, hands
// it to internal/level, and prints what came back. If a fetch fails,
// the corresponding evidence is simply absent, and the judge reports
// the requirement as unevaluated rather than as met.
package levelcmd

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
	yaml "go.yaml.in/yaml/v4"

	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/evidence"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/level"
	"github.com/monumental-archive/stele/internal/osv"
	"github.com/monumental-archive/stele/internal/population"
	"github.com/monumental-archive/stele/internal/verify"
	"github.com/monumental-archive/stele/internal/vexjoin"
	"github.com/monumental-archive/stele/internal/workflow"
)

// defaultNotesRef makes the verb answer with no configuration: git's own
// notes ref. The branch has no such default, because each repository
// states its own (resolveRef).
const defaultNotesRef = "refs/notes/commits"

// refUsage is what --ref says of itself on both forms.
const refUsage = "fully qualified branch ref to measure (default: the branch the remote's HEAD names)"

// errPolicyOverRepo refuses a declared population over one named
// repository: it is a statement about an organisation's listing, and
// here it could only veto the question that was asked, so it is refused
// rather than reinterpreted (the stele#79 shape).
var errPolicyOverRepo = errors.New(
	"--policy declares a population and --repo already is one — the declaration cannot apply",
)

// errNoBranch is a repository that does not say which branch is its own.
var errNoBranch = errors.New("the remote's HEAD names no branch — name the one to measure with --ref")

// maxManifestProbes bounds the search for a release's checksum
// manifest. The manifest is found by CONTENT — an asset whose lines
// parse as sha256sum records — because a name is a convention and
// this tool must not require one. The bound keeps that search from
// downloading a whole release.
const maxManifestProbes = 12

// sha256HexRE is what a sha256sum record's first field looks like.
var sha256HexRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// levelArgs is everything the three tracks read.
type levelArgs struct {
	track level.Track
	repo  string
	org   string
	// ref is the branch the source track measures, "" until resolveRef
	// has asked the repository for its own.
	ref         string
	notesRef    string
	tag         string
	shieldPath  string
	policy      command.PolicyFlag
	atLeast     *minimums
	jsonOut     bool
	root        command.RootFlags
	owner, name string
	// surfaces is where this repository publishes, as its population
	// row declared it — nil where nothing was declared, which is not
	// the same as a declared empty set and resolves to the opposite of
	// it (surfaceSet). It says WHERE to look and reaches no verdict.
	surfaces []population.Surface
	// git reads the source track's history, fetched once per
	// repository for the run; nil for the tracks that read none.
	git *gitfetch.Session
}

// Command declares `stele level` over what the binary hands every
// command.
func Command(base *command.Env) *command.Node { return levelCommand(newLevelEnv(base)) }

// levelCommand declares `stele level <track>`. A leading flag names no
// track, which is every track: judged one after another, or with
// --out-dir published as files, the board form.
func levelCommand(e *levelEnv) *command.Node {
	cell := func(track level.Track, about string) *command.Node {
		return command.Leaf(e, track.Key(), func(ctx context.Context, e *levelEnv, args []string) error {
			return levelTrack(ctx, e, track, args)
		}, about)
	}

	return &command.Node{
		Name: "level", Noun: "track", About: `what the evidence supports, per track, from
SLSA's own requirements; exit 0 pass, 1 fail,
4 could-not-judge. Takes --repo or --org: no
clone, no trusted root, and the only policy
it reads decides who is ASKED, never what the
answer is. An --org population is the forge's
own listing, narrowed by whatever the org
declared, folded to its weakest member. A run
says why each level above the one reached did
not hold, and --at-least holds it to a
minimum. --repo with no track judges every
track in turn; with --out-dir and no track it
publishes every cell instead of folding, as
this run measured it:`,
		Flags: command.Bind(e, levelEvery),
		Also: "or --repo <owner>/<name> to judge every track," +
			" with --out-dir <dir> to publish each as its own document",
		Subs: []*command.Node{
			cell(level.TrackBuild, `provenance, its authenticity, and the platform's own
certificate claims about the runner and the workflow
that held the signing capability`),
			cell(level.TrackSource, `the source chain measured with no expected identity:
the summary attestation, continuity, history, the
controls each link records, and two-party review`),
			cell(level.TrackDependency, `the DRAFT dependency track (not part of SLSA v1.2,
and marked draft in every output): an inventory per
shipped artifact, findings triaged, and where the
build fetched its dependencies from`),
		},
	}
}

// levelTrack measures one track.
func levelTrack(ctx context.Context, e *levelEnv, track level.Track, args []string) error {
	la, err := parseLevelArgs(e, track, args)
	if err != nil {
		return err
	}

	return la.judge(ctx, e, levelName(track), track)
}

// judge measures each track in turn, prints what it found and ends as
// the worst of them. name is the command, which its refusals say.
func (la *levelArgs) judge(ctx context.Context, e *levelEnv, name string, tracks ...level.Track) error {
	out := e.Progress(la.jsonOut)

	// Before the first measurement: a run refused as a wrong invocation
	// has printed no level.
	if slices.Contains(tracks, level.TrackSource) {
		la.git = e.NewGitSession(sourceWant(la.ref, la.notesRef), out.Logf)
		defer command.CloseSession(la.git, e.Stderr)

		if err := la.settle(ctx, name); err != nil {
			return err
		}
	}

	failures := make([]error, 0, len(tracks))

	for _, track := range tracks {
		one := *la
		one.track = track

		err := one.judgeTrack(ctx, e, out)

		// An interrupted run has no level to state, for this track or the
		// rest.
		if cut := command.Interrupted(ctx); cut != nil {
			return cut
		}

		failures = append(failures, err)
	}

	return command.Worst(failures...)
}

// settle refuses, as name, a run that cannot read history on this
// machine, and one over a single repository that does not say which branch
// is its own. A remote that could not be asked is no refusal: its history
// is unreadable, which the measurement says.
func (la *levelArgs) settle(ctx context.Context, name string) error {
	if err := la.git.Check(ctx); err != nil {
		return command.UsageOf(name, err)
	}

	if la.org != "" {
		return nil
	}

	if err := la.resolveRef(ctx); errors.Is(err, errNoBranch) {
		return command.UsageOf(name, err)
	}

	return nil
}

// judgeTrack measures one track and prints it.
func (la *levelArgs) judgeTrack(ctx context.Context, e *levelEnv, out *command.Latch) error {
	assessment := la.atLeast.hold(la.assess(ctx, e, out))

	if err := command.Interrupted(ctx); err != nil {
		return err
	}

	subject := la.org
	if subject == "" {
		subject = assessment.Subject()
	}

	out.Logf("level: %s %s: %s %s [%s]",
		la.track.Key(), subject, assessment.Track().Name(), assessment.Level(), assessment.Ladder())

	// A --json run's document carries these already.
	if !la.jsonOut {
		for _, s := range assessment.Shortfalls() {
			out.Logf("level: %s: %s: level %d %s: %s — the specification requires: %s",
				s.Subject, s.Requirement.ID, s.Requirement.Level, s.Determination, s.Reason, s.Requirement.Text)
		}
	}

	if out.Err != nil {
		return command.AsOutput(out.Err)
	}

	if la.shieldPath != "" {
		// Rendered beside the report from the same seal, so no copy of
		// the level can drift from another.
		if err := command.WriteDoc("--shield", la.shieldPath, command.SharedRW, assessment.Shield().Encode); err != nil {
			return command.AsOutput(err)
		}
	}

	return e.EmitReport(ctx, assessment.Report(), la.jsonOut)
}

// levelName is one track's command name, which its refusals say.
func levelName(track level.Track) string { return boardName + " " + track.Key() }

// parseLevelArgs parses flags. Only --repo is required, and it names
// what to look at rather than what to expect.
func parseLevelArgs(e *levelEnv, track level.Track, args []string) (*levelArgs, error) {
	la := &levelArgs{track: track, atLeast: newMinimums(track)}

	fs := flag.NewFlagSet(levelName(track), flag.ContinueOnError)
	fs.StringVar(&la.repo, "repo", "", "owner/repo to measure (this or --org)")
	fs.StringVar(&la.org, "org", "", "organisation whose repositories to measure (this or --repo)")
	fs.BoolVar(&la.jsonOut, "json", false, "emit the judgment as one JSON report document on stdout")
	fs.StringVar(&la.shieldPath, "shield", "", "write a shields.io endpoint document for this judgment here")
	fs.StringVar(&la.ref, "ref", "", refUsage)
	fs.StringVar(&la.notesRef, "notes-ref", defaultNotesRef, "fully qualified notes ref carrying the source chain")
	fs.StringVar(&la.tag, "tag", "", "release to measure (default: the repository's highest released version)")
	la.policy.Register(fs,
		", whose declared population scopes --org (membership only: no declaration reaches a verdict)")
	la.atLeast.register(fs)
	la.root.Register(fs)

	if err := e.Parse(fs, args); err != nil {
		return nil, err
	}

	switch {
	case la.repo != "" && la.org != "":
		// Two populations is two questions; answering one and labelling
		// it the other is how a measurement stops meaning anything.
		return nil, command.UsageOf(fs.Name(), errors.New("--repo and --org name two different populations — choose one"))
	case la.repo != "" && la.policy.Path != "":
		return nil, command.UsageOf(fs.Name(), errPolicyOverRepo)
	case la.org != "":
		la.owner = la.org

		return la, nil
	case la.repo == "":
		return nil, command.UsageOf(fs.Name(), errors.New("--repo or --org is required"))
	}

	repo, err := repoFlag(la.repo)
	if err != nil {
		return nil, command.UsageOf(fs.Name(), err)
	}

	la.owner, la.name = repo.Owner, repo.Name

	return la, nil
}

// repoFlag reads the repository --repo names.
func repoFlag(value string) (verify.Repository, error) {
	owner, name, _ := strings.Cut(value, "/")
	if owner == "" || name == "" {
		return verify.Repository{}, errors.New("--repo must be owner/repo")
	}

	return verify.Repository{Owner: owner, Name: name}, nil
}

// assessOrg measures every repository in the organisation's
// population for this track and folds the results.
//
// The population is the listing, narrowed by whatever the
// organisation declared about it (stele#153) — a repository that
// bears no evidence on this track is not measured here, because a
// cell that can never be filled reads as a gap forever and an
// organisation learns to stop reading a board that is permanently
// amber. What it is NOT is an excuse: a repository that is asked is
// measured on the platform's own facts, and no declaration can lift
// its rung or hide a shortfall it did establish.
func (la *levelArgs) assessOrg(ctx context.Context, e *levelEnv, out *command.Latch) *level.Assessment {
	forge := e.NewForge()

	pop, err := la.members(ctx, forge)
	if err != nil {
		out.Logf("level: the organisation's population could not be enumerated: %v", err)

		// Sealed rather than measured: a run that does not know who it
		// was asking about has measured nobody, and the report says so
		// with the cause in it rather than only on this log.
		return level.Unenumerated(la.track, la.org, err, e.Clock())
	}

	members := make([]*level.Evidence, 0, len(pop.members))

	for _, name := range pop.members {
		member := *la
		member.name = name
		member.surfaces = pop.set.Surfaces(name)

		members = append(members, member.gather(ctx, e, forge, out))
	}

	out.Logf("level: measured %d of %s's repositories", len(members), la.org)

	for _, name := range pop.unlooked {
		out.Logf("level: %s: not looked at — outside the declared enumeration coverage", name)
	}

	return level.AssessPopulation(la.track, members, pop.unlooked, e.Clock())
}

// enumerated is one run's population: the members to measure, the
// ones it could not look at, and the set both came out of.
//
// The set travels with them because a second question is asked of it
// per member — where that repository publishes (surfaceSet) — and
// re-resolving a population to ask it would be a second enumeration,
// which is the one thing this tool has exactly one of (stele#153).
type enumerated struct {
	set      *population.Set
	members  []string
	unlooked []string
}

// members enumerates the organisation's population for this track,
// through the one component allowed to enumerate one: the repositories
// to measure, then the ones this run could not look at.
//
// A failure here is not survivable by measuring what happened to
// arrive: a partial listing, or a listing that does not reconcile
// with the declaration, is a run that does not know its own
// population — and AssessPopulation folds an empty population into a
// blind ladder, which is the honest answer to a question nobody could
// ask.
//
// A member outside the declared enumeration coverage is the one thing
// that is neither: the run knows it is there and knows it did not see
// it. It is carried out of here BESIDE the members rather than among
// them, because it is judged on nothing and must lower nobody's rung
// — what it does is keep the fold from being published as though it
// covered the whole population.
func (la *levelArgs) members(ctx context.Context, forge gh.Forge) (*enumerated, error) {
	var declared *population.Declaration

	if la.policy.Path != "" {
		doc, err := la.policy.Load()
		if err != nil {
			// Named here, because this cause travels IN the sealed
			// report and the document carries no other verb.
			return nil, fmt.Errorf("level: %w", err)
		}

		declared = doc.Population
	}

	pop, err := population.Resolve(ctx, population.Scope{Org: la.org}, forge, declared)
	if err != nil {
		return nil, err
	}

	members, err := pop.Members(la.track)
	if err != nil {
		return nil, err
	}

	unlooked := pop.UnexercisedMembers(la.track)
	for i, name := range unlooked {
		// Spelled as the members are, because they end up in one
		// document: a subject named two ways in one report is two
		// subjects to anything reading it.
		unlooked[i] = la.org + "/" + name
	}

	return &enumerated{set: pop, members: members, unlooked: unlooked}, nil
}

// assess gathers what it can and hands it to the judge.
//
// Fetch failures are not returned: they are absences in the evidence,
// and the judge turns an absence into an unevaluated requirement. A
// tool that refused to answer because one read failed would be less
// useful than one that answers with the gap named.
func (la *levelArgs) assess(ctx context.Context, e *levelEnv, out *command.Latch) *level.Assessment {
	if la.org != "" {
		return la.assessOrg(ctx, e, out)
	}

	return level.Assess(la.track, la.gather(ctx, e, e.NewForge(), out))
}

// gather fetches one repository's evidence for the selected track.
func (la *levelArgs) gather(ctx context.Context, e *levelEnv, forge gh.Forge, out *command.Latch) *level.Evidence {
	ev := &level.Evidence{
		Owner: la.owner, Repo: la.name, Now: e.Clock(),
	}

	switch la.track {
	case level.TrackSource:
		la.gatherSource(ctx, e, ev, forge, out)
	case level.TrackBuild:
		la.gatherBuild(ctx, e, ev, forge, out)
	case level.TrackDependency:
		la.gatherDependency(ctx, e, ev, forge, out)
	}

	return ev
}

// gatherSource reads the branch and its chain from the history it
// fetches itself (stele#384) — no checkout, no source, and no
// declaration of who ought to have signed.
//
// A history that could not be fetched is an absence, not a refusal:
// the requirements that need no chain are still measured, and the
// ones that do stay unevaluated with the fetch's own words logged.
func (la *levelArgs) gatherSource(
	ctx context.Context, e *levelEnv, ev *level.Evidence, forge gh.Forge, out *command.Latch,
) {
	if err := la.resolveRef(ctx); err != nil {
		out.Logf("level: %s/%s: history unreadable: %v", la.owner, la.name, err)

		return
	}

	ev.Ref = la.ref

	hist, herr := la.history(ctx)
	if herr != nil {
		out.Logf("level: %s: history unreadable: %v", la.ref, herr)
	} else {
		ev.HistoryFetch = &level.HistoryFetch{FilterIgnored: la.git.IgnoredFilter(la.owner, la.name)}
		la.gatherRevisions(ctx, ev, hist, out)
	}

	ev.Live = la.liveRules(ctx, forge, out)

	measurer, err := la.measurer(ctx, e)
	if err != nil {
		out.Logf("level: %v", err)

		return
	}

	if herr != nil {
		out.Logf("level: the source chain could not be measured: %v", herr)
	} else {
		la.measureChain(ctx, ev, hist, measurer, out)
	}

	la.gatherApprovals(ctx, ev, forge, out)
}

// resolveRef settles which branch is measured: the one --ref named, else
// the repository's own, which git states in the fetch the measurement
// reads its history from. Asked again it answers the same.
func (la *levelArgs) resolveRef(ctx context.Context) error {
	if la.ref != "" {
		return nil
	}

	branch, named, err := la.git.DefaultBranch(ctx, la.owner, la.name)

	switch {
	case err != nil:
		return err
	case !named:
		return errNoBranch
	}

	la.ref = branch

	return nil
}

// history fetches the repository the measured branch is in, once the
// --ref naming that branch is known to be fully qualified.
func (la *levelArgs) history(ctx context.Context) (*gitrepo.Repo, error) {
	if err := verify.QualifiedRef(la.ref); err != nil {
		return nil, err
	}

	return la.git.Repo(ctx, la.owner, la.name)
}

// gatherRevisions reads the measured branch's whole first-parent line.
func (la *levelArgs) gatherRevisions(ctx context.Context, ev *level.Evidence, hist *gitrepo.Repo, out *command.Latch) {
	revs, err := hist.Revisions(ctx, la.ref, time.Time{})
	if err != nil {
		out.Logf("level: %s: history unreadable: %v", la.ref, err)
	}

	for _, r := range revs {
		ev.Revisions = append(ev.Revisions,
			level.Revision{ID: r.ID, Subject: r.Subject, Parents: r.Parents, Time: r.Time})
	}
}

// measureChain measures the branch's source chain from its tip.
func (la *levelArgs) measureChain(
	ctx context.Context, ev *level.Evidence, hist *gitrepo.Repo, measurer verify.Measurer, out *command.Latch,
) {
	h, err := hist.Snapshot(ctx, la.ref, la.notesRef)
	if err != nil {
		out.Logf("level: the source chain could not be measured: %v", err)

		return
	}

	measured, err := verify.MeasureChain(
		verify.Repository{Owner: la.owner, Name: la.name}, h, measurer, out.Logf,
	)

	switch {
	case errors.Is(err, verify.ErrNoChain):
		ev.NoChain = true
	case err != nil:
		out.Logf("level: the source chain could not be measured: %v", err)
	default:
		ev.Measured = measured
		out.Logf("level: measured %d link(s), signed by %v", measured.Links(), measured.Signers())
	}
}

// sourceWant is what the source track fetches: the measured branch
// commits-only, the repository's own where none is named, and the ledger
// whole.
func sourceWant(ref, notesRef string) gitfetch.Want {
	want := gitfetch.Want{NotesRefs: []string{notesRef}}

	if ref == "" {
		want.DefaultBranch = true
	} else {
		want.Branches = []string{ref}
	}

	return want
}

// maxApprovalReads bounds the review-history walk. Two API reads per
// revision over an unbounded history is a walk that never ends on an
// old repository; hitting the bound is logged and leaves the map nil,
// which the judge reports as unevaluated — never as a pass.
const maxApprovalReads = 200

// gatherApprovals reads, for each revision, how many distinct trusted
// persons the forge's own review history says agreed to it — the
// source track's level-four evidence.
//
// Skipped when the recorded control plus the forge's live rules
// already settle the judgment: that pair is stronger evidence (a
// contemporaneous record, corroborated), and reading a whole review
// history to re-answer a settled question is cost without sight.
func (la *levelArgs) gatherApprovals(ctx context.Context, ev *level.Evidence, forge gh.Forge, out *command.Latch) {
	if recordSettlesReview(tipProperties(ev), ev.Live) {
		return
	}

	reader, ok := forge.(gh.ApprovalsReader)
	if !ok {
		out.Logf("level: this forge cannot serve review history")

		return
	}

	if len(ev.Revisions) == 0 {
		return
	}

	if len(ev.Revisions) > maxApprovalReads {
		out.Logf("level: %d revisions exceed the %d-read bound for review history, so two-party review"+
			" stays unevaluated", len(ev.Revisions), maxApprovalReads)

		return
	}

	approvals := make(map[string]int, len(ev.Revisions))

	for _, r := range ev.Revisions {
		parties, found, err := reader.Approvals(ctx, la.owner, la.name, r.ID)
		if err != nil {
			out.Logf("level: review history for %.12s unreadable: %v", r.ID, err)

			continue // absent from the map, which the judge reads as unevaluated
		}

		if found {
			approvals[r.ID] = parties
		}
	}

	ev.Approvals = approvals
	out.Logf("level: review history read for %d of %d revision(s)", len(approvals), len(ev.Revisions))
}

// tipProperties lists the controls the measured tip records, empty
// when no tip was reached.
func tipProperties(ev *level.Evidence) []string {
	if ev.Measured == nil {
		return nil
	}

	tip, ok := ev.Measured.Tip()
	if !ok {
		return nil
	}

	return tip.Properties()
}

// recordSettlesReview reports whether the tip's recorded two-party
// control, corroborated by the forge's live rules, already answers the
// review question.
func recordSettlesReview(props []string, live *level.LiveRules) bool {
	if live == nil || live.RequiredApprovals < 1 {
		return false
	}

	for _, got := range props {
		if level.SameControl(got, "SLSA_SOURCE_SCS_TWO_PARTY_REVIEW") {
			return true
		}
	}

	return false
}

// liveRules reads the forge's own effective rules for the measured
// branch — the platform's independent statement of what is enforced
// NOW. A chain link's recorded controls are written by the
// repository's own workflow, so the judge holds a control rung only
// where this answer corroborates the record; nil (an unreadable read)
// leaves those rungs unevaluated rather than letting a repository's
// record about itself stand alone.
func (la *levelArgs) liveRules(ctx context.Context, forge gh.Forge, out *command.Latch) *level.LiveRules {
	reader, ok := forge.(gh.RulesReader)
	if !ok {
		out.Logf("level: this forge cannot serve branch rules, so recorded controls have no corroboration")

		return nil
	}

	branch := strings.TrimPrefix(la.ref, "refs/heads/")

	live, err := gh.EnforcedControls(ctx, reader, la.owner, la.name, branch)
	if err != nil {
		out.Logf("level: %s: effective rules unreadable, so recorded controls have no corroboration: %v",
			branch, err)

		return nil
	}

	out.Logf("level: %s: forge rules: restrictive=%t force-push-blocked=%t required-approvals=%d",
		branch, live.Restrictive, live.ForcePushBlocked, live.RequiredApprovals)

	return live
}

// gatherBuild gathers the build track over every surface this
// repository publishes on, as gatherDependency does: one
// level.PublishSurface per declared surface, each saying what was
// missing on it, and NO fallback from one surface to another. A
// release that answered never stands in for a stream that could not
// be read; the detectors ask the coverage question before they count
// a single artifact.
func (la *levelArgs) gatherBuild(
	ctx context.Context, e *levelEnv, ev *level.Evidence, forge gh.Forge, out *command.Latch,
) {
	for _, s := range la.surfaceSet() {
		surface := level.PublishSurface{Name: s.Name()}

		switch *s.Kind {
		case population.SurfaceRelease:
			la.buildOnRelease(ctx, e, ev, &surface, forge, out)
		case population.SurfaceContinuousDigest:
			la.buildOnContinuous(ctx, e, ev, &surface, s, forge, out)
		}

		ev.PublishSurfaces = append(ev.PublishSurfaces, surface)
	}

	// The capability boundary is a question about the certificate's
	// signing workflow, whichever surface the artifact came from.
	ev.SignerRunsTenantCode = capabilityBoundary(ctx, forge, ev.Subjects)
}

// buildOnRelease gathers the release surface: the newest release's
// artifacts and the platform claims behind each one's provenance.
func (la *levelArgs) buildOnRelease(
	ctx context.Context, e *levelEnv, ev *level.Evidence, surface *level.PublishSurface, forge gh.Forge,
	out *command.Latch,
) {
	rel := la.releaseSubjects(ctx, forge, out)
	if rel.missing != "" {
		surface.Missing = append(surface.Missing, rel.missing)

		return
	}

	tag, subjects := rel.tag, rel.subjects

	measurer, err := la.measurer(ctx, e)
	if err != nil {
		out.Logf("level: %v", err)
		surface.Missing = append(surface.Missing, noTrustMaterial)

		return
	}

	files, registry := 0, 0
	measured := make([]level.Subject, 0, len(subjects))

	for _, sub := range subjects {
		s := level.Subject{Name: sub.name}

		bundles, err := forge.Attestations(ctx, la.owner, la.name, sub.digest)
		if err != nil {
			// A read error is never evidence about the artifact: the
			// store was not seen, so the surface is unreached. The
			// remaining subjects are still read, so the account names
			// every digest that failed.
			out.Logf("level: attestations of %s unreadable: %v", shortDigest(sub.digest), err)
			surface.Missing = append(surface.Missing, fmt.Sprintf(
				"the attestation store could not be read for %s (%s): %v", sub.name, sub.digest, err,
			))

			continue
		}

		// The release surface declares no signer: whose provenance a
		// release carries is the certificate's to say, and the
		// detectors read it from there.
		la.measureProvenance(measurer, &s, bundles, sub.digest, nil)

		if !s.Verified && sub.listed {
			// No BUILD PROVENANCE for this digest. Before calling that a
			// breach, ask what the asset IS: a release ships evidence
			// documents beside its artifacts, and a bundle cannot carry
			// provenance about itself. The fetch is paid only for these
			// anomalies, and the answer comes from the bytes rather than
			// from a naming convention. A registry subject skips it:
			// the release's own manifest typed it an artifact, and
			// there is no asset to fetch; so does a file the release
			// does not list, for the same reason.
			evidenceDoc, err := la.evidenceDocument(ctx, forge, tag, sub.name)
			if err != nil {
				// Unverified artifact or evidence about the release:
				// this run cannot say which, and only the first would
				// refute.
				surface.Missing = append(surface.Missing, unreadAsset(tag, sub.name, err))

				continue
			}

			if evidenceDoc {
				out.Logf("level: %s is an evidence document, not a build subject", sub.name)

				continue
			}
		}

		if sub.registry {
			registry++
		} else {
			files++
		}

		measured = append(measured, s)
	}

	if len(surface.Missing) > 0 {
		// A partial population is not judged: the coverage guard
		// exists so a rung is never sealed across artifacts this run
		// knowingly did not see (stele#252).
		out.Logf("level: release %s: %d read(s) did not finish, so no artifact is judged",
			tag, len(surface.Missing))

		return
	}

	ev.Subjects = append(ev.Subjects, measured...)

	out.Logf("level: release %s: %d artifact(s) measured (%d file, %d registry)",
		tag, files+registry, files, registry)
}

// noTrustMaterial is the absence a surface reports when no trust root
// could be resolved: nothing the store holds could be proven, which is
// a statement about this run's sight and never about the publish.
const noTrustMaterial = "no trust material could be resolved, so nothing the store holds could be proven"

// measureProvenance finds the artifact's BUILD PROVENANCE among the
// bundles the store holds for its digest. A non-nil signer keeps only
// bundles whose certificate identity it matches — the declared
// identity of a surface that names one; it decides WHOSE bundles are
// read, never what they prove.
//
// Selecting by predicate type matters: a digest carries several
// attestations — provenance, the verdict summarising it, the build
// enrichment — and taking whichever verified first read the build
// track's facts off whatever the store happened to return, which is
// how a verifier's identity ended up standing in for a builder's.
func (la *levelArgs) measureProvenance(
	m verify.Measurer, s *level.Subject, bundles []jsonx.Raw, digest string, signer *regexp.Regexp,
) {
	for _, raw := range bundles {
		verified, err := m.MeasureAttestation(raw, digest)
		if err != nil {
			continue
		}

		if signer != nil && !signer.MatchString(verified.SAN) {
			continue // somebody else's signature over these bytes: not this surface's evidence
		}

		build, isProvenance := provenanceShape(verified.Payload)
		if !isProvenance {
			continue
		}

		s.Verified = true
		s.Cert = verified.Extensions
		s.BuildType, s.UnrecognisedParameters = build.buildType, build.unrecognised

		return
	}
}

// evidenceDocument reports whether a release asset is evidence ABOUT
// the release rather than an artifact OF it — an attestation bundle,
// an inventory, a triage decision, a digest manifest. Judged from the
// bytes: every one of these formats names itself. A read error is
// returned, never answered: "could not read it" and "it is an
// artifact" are different facts, and only the second can refute.
func (la *levelArgs) evidenceDocument(ctx context.Context, forge gh.Forge, tag, name string) (bool, error) {
	raw, err := forge.Asset(ctx, la.owner, la.name, tag, name)
	if err != nil {
		return false, err
	}

	if len(parseDigestManifest(string(raw))) > 0 {
		return true, nil
	}

	// Each format names itself. A release's evidence is JSON that
	// declares what it is; its artifacts are the bytes a build
	// produced. Recognising a format is not a naming convention — the
	// marker is inside the document, so a producer may call the file
	// anything.
	for _, marker := range [][]byte{
		[]byte(`"dsseEnvelope"`), []byte(`"payloadType"`), // an attestation bundle
		[]byte(`"spdxVersion"`), []byte(`"bomFormat"`), // an inventory
		[]byte("openvex.dev/ns"),                  // a triage decision
		[]byte(`"classes"`), []byte(`"storeVsa"`), // an evidence manifest
	} {
		if bytes.Contains(raw, marker) {
			return true, nil
		}
	}

	return false, nil
}

// unreadAsset is the account a release surface owes for an asset it
// had to read to tell an artifact from evidence about the release, and
// could not.
func unreadAsset(tag, name string, err error) string {
	return fmt.Sprintf("release %s: asset %s could not be read, so whether it is an artifact or evidence"+
		" about the release is unknown: %v", tag, name, err)
}

// declaredBuild is what a build's provenance declares about it: the
// buildType, and any externalParameter the buildType's published
// schema does not describe. A parameter outside the schema is one a
// consumer cannot form an expectation about, which is what the
// completeness requirement is for. The zero value is provenance that
// declares nothing this tool can judge.
type declaredBuild struct {
	buildType    string
	unrecognised []string
}

// provenanceShape reads what the build declared about itself, and
// reports whether the statement is build provenance at all.
func provenanceShape(statement []byte) (declaredBuild, bool) {
	stmt, err := jsonx.DecodeForeign[provenanceStatement](statement)
	if err != nil || stmt.PredicateType == nil || !strings.HasPrefix(*stmt.PredicateType, provenancePredicate) {
		return declaredBuild{}, false
	}

	if stmt.Predicate == nil || stmt.Predicate.BuildDefinition == nil {
		return declaredBuild{}, true
	}

	def := stmt.Predicate.BuildDefinition
	if def.BuildType == nil {
		return declaredBuild{}, true
	}

	known := buildTypeSchemas[*def.BuildType]
	if known == nil {
		// A buildType this tool has no schema for: its parameters
		// cannot be judged, so none are reported unrecognised. The
		// detector turns an unknown buildType into UNDETERMINED.
		return declaredBuild{}, true
	}

	var unrecognised []string

	for _, key := range slices.Sorted(maps.Keys(def.ExternalParameters)) {
		if !slices.Contains(known, key) {
			unrecognised = append(unrecognised, key)
		}
	}

	return declaredBuild{buildType: *def.BuildType, unrecognised: unrecognised}, true
}

// provenancePredicate is the SLSA build provenance predicate type, the
// spec's own identifier for "this document describes how an artifact
// was built".
const provenancePredicate = "https://slsa.dev/provenance/v"

// provenanceStatement is the minimal read of a build provenance
// statement the build track needs.
type provenanceStatement struct {
	PredicateType *string `json:"predicateType"`
	Predicate     *struct {
		BuildDefinition *struct {
			BuildType          *string              `json:"buildType"`
			ExternalParameters map[string]jsonx.Raw `json:"externalParameters"`
		} `json:"buildDefinition"`
	} `json:"predicate"`
}

// buildTypeSchemas is the published parameter schema of each buildType
// this tool can judge — the buildType's own specification, not an
// organisation's expectation. A buildType absent here is unjudged
// rather than assumed complete.
//
//nolint:gochecknoglobals // the schemas are constants; Go has no const map
var buildTypeSchemas = map[string][]string{
	// https://actions.github.io/buildtypes/workflow/v1
	"https://actions.github.io/buildtypes/workflow/v1": {"workflow", "inputs", "vars"},
}

// signingWorkflow is the workflow one certificate says held the signing
// capability: its identity, and the commit it was read at.
type signingWorkflow struct{ uri, digest string }

// capabilityBoundary answers, for every workflow the subjects'
// certificates name, whether it executes any caller-controlled step.
// Each workflow is read here, once, however many subjects it signed:
// the judge is handed answers and reads nothing.
func capabilityBoundary(
	ctx context.Context, forge gh.Forge, subjects []level.Subject,
) func(uri, digest string) (bool, error) {
	type answer struct {
		tenant bool
		err    error
	}

	read := map[signingWorkflow]answer{}

	for i := range subjects {
		w := signingWorkflow{uri: subjects[i].Cert.BuildSignerURI, digest: subjects[i].Cert.BuildSignerDigest}
		if w.digest == "" {
			continue // the judge refuses it unasked, and there is no commit to read at
		}

		if _, done := read[w]; done {
			continue
		}

		tenant, err := w.runsTenantCode(ctx, forge)
		read[w] = answer{tenant: tenant, err: err}
	}

	return func(uri, digest string) (bool, error) {
		got, ok := read[signingWorkflow{uri: uri, digest: digest}]
		if !ok {
			// The judge asks about the subjects' own certificates and
			// refuses one that lacks either half before it asks, so
			// every pair it can name was read above.
			return false, errors.New("no artifact's certificate names it, so it was never read")
		}

		return got.tenant, got.err
	}
}

// runsTenantCode reads the workflow and reports whether it executes any
// caller-controlled step.
//
// This is Build L3's unforgeability requirement, checked rather than
// assumed: the certificate names the workflow and the commit, so the
// workflow's own text at that commit says whether tenant code could
// reach the signing material.
func (w signingWorkflow) runsTenantCode(ctx context.Context, forge gh.Forge) (bool, error) {
	ref, ok := splitWorkflowURI(w.uri)
	if !ok {
		return false, fmt.Errorf("the signing identity %q does not name a workflow", w.uri)
	}

	content, found, err := forge.FileAt(ctx, ref.Owner, ref.Repo, ref.Path, w.digest)
	if err != nil {
		return false, err
	}

	if !found {
		return false, fmt.Errorf("%s carries no %s at %.12s", ref.Owner+"/"+ref.Repo, ref.Path, w.digest)
	}

	return runsTenantCode(content), nil
}

// splitWorkflowURI reads the workflow a signing identity names: the
// reference a job's `uses:` carries, behind the forge's address.
func splitWorkflowURI(uri string) (workflow.Ref, bool) {
	if _, address, ok := strings.Cut(uri, "://"); ok {
		uri = address
	}

	address, version, _ := strings.Cut(uri, "@")
	_, named, _ := strings.Cut(address, "/") // drop the host
	owner, rest, _ := strings.Cut(named, "/")
	repo, path, _ := strings.Cut(rest, "/")

	if owner == "" || repo == "" || path == "" {
		return workflow.Ref{}, false
	}

	return workflow.Ref{Owner: owner, Repo: repo, Path: path, Version: version}, true
}

// callerValueRE finds an expansion of a value the caller supplies.
var callerValueRE = regexp.MustCompile(`\$\{\{[^}]*\b(?:inputs|github\.event)\.`)

// workflowSteps is the part of a workflow this check reads: what each
// step runs, and what it resolves an action from. A field is read from
// the key of its own name in lower case, which is how yaml spells one.
type workflowSteps struct {
	Jobs map[string]struct {
		Steps []struct {
			Run  string
			Uses string
		}
	}
}

// runsTenantCode reports whether a workflow executes anything the
// caller decides.
//
// The distinction this makes is the whole point, and getting it wrong
// in either direction is expensive. A caller value expanded INTO a
// run body becomes shell text the caller wrote, in a job holding the
// signing capability. The same value passed through `env:` does not:
// the script reads a variable, and no caller string is ever parsed as
// code. That is the recommended hardening, so a check that flagged it
// would refuse exactly the workflows that got it right — as a first
// regex here did, against a signer whose own comment reads "nothing
// the caller controls is ever expanded into run:".
//
// Hence a parse rather than a pattern: only the `run` and `uses`
// fields are read, which is precisely where caller-controlled code
// would have to appear.
func runsTenantCode(content []byte) bool {
	var doc workflowSteps
	if err := yaml.Unmarshal(content, &doc); err != nil {
		// Unreadable is not safe: a workflow this check cannot parse is
		// one it cannot clear.
		return true
	}

	for _, job := range doc.Jobs {
		for _, step := range job.Steps {
			if callerValueRE.MatchString(step.Run) || strings.Contains(step.Uses, "${{") {
				return true
			}
		}
	}

	return false
}

// gatherDependency reads which published artifacts carry a published
// inventory beside them — on every surface this repository publishes
// on, and on nothing else.
//
// The surface set is where the defect was. Every detector on this
// track judged a RELEASE, so a repository that publishes rolling
// digests instead of releases was permanently unevaluated no matter
// what its publish path enforced: each answer was correct about what
// it had looked at, and what it had looked at was the release
// surface, hard-coded as the only surface a publish can have
// (stele#249). Which surfaces a repository publishes on is a fact
// about that repository, so it is declared and it is plural.
//
// Every surface is gathered. There is deliberately NO fallback from
// one to another — a repository declaring both is judged on both, and
// a release gather that found nothing may not be quietly answered by
// a continuous one, because absence read as compliance is the failure
// mode that costs more than the missing rung.
func (la *levelArgs) gatherDependency(
	ctx context.Context, e *levelEnv, ev *level.Evidence, forge gh.Forge, out *command.Latch,
) {
	for _, s := range la.surfaceSet() {
		surface := level.PublishSurface{Name: s.Name()}

		switch *s.Kind {
		case population.SurfaceRelease:
			la.dependencyOnRelease(ctx, e, ev, &surface, forge, out)
		case population.SurfaceContinuousDigest:
			la.dependencyOnContinuous(ctx, e, ev, &surface, s, forge, out)
		}

		ev.PublishSurfaces = append(ev.PublishSurfaces, surface)
	}
}

// surfaceSet is where this repository publishes: what it declared, or
// the default expression where it declared nothing.
//
// The declaration decides WHERE TO LOOK and can reach no further —
// the same line --org already draws (stele#153). internal/level is
// handed evidence and never a policy, so there is no route from
// anything an organisation writes down to a rung; the worst a wrong
// surface can do is send this run to a place with nothing in it,
// which reports as unevaluated with the place named.
func (la *levelArgs) surfaceSet() []population.Surface {
	if la.surfaces == nil {
		return population.DefaultSurfaces()
	}

	return la.surfaces
}

// dependencyOnRelease gathers the release surface: the newest
// release's artifacts, the inventories published beside them, and the
// triage decisions published beside those.
//
// An absence HERE is conclusive, which is why this leg refutes where
// the continuous one cannot. A release's asset list is the complete
// enumeration of what that publish emitted, so an inventory missing
// from it is an inventory the publish did not emit.
func (la *levelArgs) dependencyOnRelease(
	ctx context.Context, e *levelEnv, ev *level.Evidence, surface *level.PublishSurface, forge gh.Forge,
	out *command.Latch,
) {
	rel := la.releaseSubjects(ctx, forge, out)
	if rel.missing != "" {
		surface.Missing = append(surface.Missing, rel.missing)

		return
	}

	tag, subjects, assets := rel.tag, rel.subjects, rel.assets

	search := la.inventories(ctx, forge, tag, assets, out)
	invs := search.found

	// The draft asks that a producer inventory the dependencies of
	// every version they RELEASE. A union document covering the whole
	// release covers each of its artifacts; requiring one document per
	// artifact was this tool inventing a publishing convention, and it
	// refused a release that ships exactly one complete inventory.
	covered := inventoryCovers(invs)

	if !covered {
		// With no covering inventory found, an asset this run could not
		// read might have been it. A read error is never evidence that
		// the release is uninventoried, so the surface is unreached.
		for _, name := range slices.Sorted(maps.Keys(search.unread)) {
			surface.Missing = append(surface.Missing, fmt.Sprintf(
				"release %s: asset %s could not be read, so whether it is an inventory is unknown: %v",
				tag, name, search.unread[name],
			))
		}

		// A search the bound stopped is a look not finished: the
		// inventory may be among the assets nobody read. The bound
		// stays — it keeps the search from downloading a release of
		// binaries — and the account tells a producer exactly why the
		// release was not measured.
		if search.stopped {
			surface.Missing = append(surface.Missing, fmt.Sprintf(
				"release %s: stopped looking for an inventory after %d of %d asset(s), so whether the"+
					" release carries one is unknown", tag, maxManifestProbes, len(assets),
			))
		}
	}

	var inventoried, uninventoried []string

	for _, sub := range subjects {
		// A registry subject is an artifact by the release's own
		// typing; only a file can be evidence ABOUT the release, and
		// only one the release lists can be read to ask.
		if sub.listed {
			evidenceDoc, err := la.evidenceDocument(ctx, forge, tag, sub.name)
			if err != nil && !covered {
				// Uninventoried or evidence about the release: this run
				// cannot say which, and only the first would refute.
				surface.Missing = append(surface.Missing, unreadAsset(tag, sub.name, err))

				continue
			}

			if evidenceDoc {
				continue // evidence about the release, not an artifact of it
			}
		}

		if covered {
			inventoried = append(inventoried, sub.name)

			continue
		}

		uninventoried = append(uninventoried, sub.name)
	}

	if len(surface.Missing) > 0 {
		// A partial population is not judged (stele#252).
		out.Logf("level: release %s: %d asset read(s) failed, so no artifact is judged", tag, len(surface.Missing))

		return
	}

	ev.Inventoried = append(ev.Inventoried, inventoried...)
	ev.Uninventoried = append(ev.Uninventoried, uninventoried...)

	out.Logf("level: release %s: %d inventoried, %d not", tag, len(ev.Inventoried), len(ev.Uninventoried))

	la.gatherIngestion(ctx, e, ev, forge, tag, invs, out)
	la.gatherTriage(ctx, e, ev, forge, tag, assets, invs, out)
	la.gatherSources(ev, invs)
}

// gatherIngestion resolves, for each dependency the release's
// inventories name, how long its version had been published before the
// release took it. That interval is the observable consequence of an
// ingestion policy, and it is a fact about published artifacts rather
// than a claim about configuration.
func (la *levelArgs) gatherIngestion(
	ctx context.Context, e *levelEnv, ev *level.Evidence, forge gh.Forge, tag string, invs map[string][]byte,
	out *command.Latch,
) {
	released, err := forge.ReleaseDate(ctx, la.owner, la.name, tag)
	if err != nil {
		out.Logf("level: release %s: publication date unreadable, so ingestion intervals are unknown: %v", tag, err)

		return
	}

	purls := inventoryPurls(invs)
	if len(purls) == 0 {
		return
	}

	intervals := make(map[string]time.Duration, len(purls))
	unresolved := 0
	own := moduleOf(la.owner, la.name)

	for _, purl := range purls {
		// The inventory names the artifact's own module alongside what
		// it depends on. A producer does not ingest its own code, and
		// its publication time is the release's own, so counting it
		// would put every quarantine floor at zero.
		if own.MatchString(purl) {
			continue
		}

		when, ok, perr := e.newPkgTime().Published(ctx, purl)
		if perr != nil || !ok {
			unresolved++

			continue
		}

		intervals[purl] = released.Sub(when)
	}

	ev.IngestionIntervals = intervals

	out.Logf("level: release %s: %d dependency publication time(s) resolved, %d not",
		tag, len(intervals), unresolved)
}

// gatherTriage scans the release's inventories for known
// vulnerabilities and joins every finding against the triage decisions
// the release publishes beside them. The draft asks that findings be
// TRIAGED, not that a release be free of them, so a decided finding is
// the requirement met.
func (la *levelArgs) gatherTriage(
	ctx context.Context, e *levelEnv,
	ev *level.Evidence, forge gh.Forge, tag string, assets []string, invs map[string][]byte, out *command.Latch,
) {
	decisions := publishedDecisions(ctx, la, forge, tag, assets, out)

	scanAndJoin(ctx, e, ev, invs, decisions, "release "+tag, out)
}

// scanAndJoin scans one surface's inventories and joins their findings
// against that surface's published decisions.
//
// Shared by both surfaces on purpose. A release publishes its
// inventory as an asset and a stream publishes it as an attestation
// over the digest, but what "scanned" and "triaged" MEAN cannot differ
// between them — two copies of this join would be two definitions of a
// decided finding, and the rung would quietly mean something different
// depending on where a repository publishes.
//
// The surface goes into the evidence whole or as a failure: an inventory
// nobody could scan leaves its findings unknown, and the rest are not
// the publish's.
func scanAndJoin(
	ctx context.Context, e *levelEnv,
	ev *level.Evidence, invs map[string][]byte, decisions *vexjoin.Decisions, where string, out *command.Latch,
) {
	if len(invs) == 0 {
		return
	}

	scanner := e.NewScanner()

	var count findingCount

	for _, name := range slices.Sorted(maps.Keys(invs)) {
		report, err := scanner.Scan(ctx, invs[name])
		if err != nil {
			out.Logf("level: inventory %s could not be scanned: %v", name, err)
			ev.Scan.Fail(fmt.Sprintf("%s: inventory %s could not be scanned: %v", where, name, err))

			return
		}

		count.join(report, decisions)
	}

	ev.Scan.Complete(count.found, count.decided)
	out.Logf("level: %s: %d advisory finding(s), %d carrying a published decision", where, count.found, count.decided)
}

// findingCount is one surface's findings: how many there are, and how
// many of those carry a published decision.
type findingCount struct {
	found   int
	decided int
}

// join counts one scan's findings and how many carry a decision, on the
// exact (advisory, package, version) triple — the same join the
// evidence walk performs, because a looser match would decide a
// vulnerability nobody looked at.
func (c *findingCount) join(report *osv.Report, decisions *vexjoin.Decisions) {
	for _, f := range report.Findings {
		c.found++

		if decisions.Has(vexjoin.KeyFromFinding(f.Advisory, f.Ecosystem, f.Package, f.Version)) {
			c.decided++
		}
	}
}

// publishedDecisions reads the triage decisions a release publishes.
// Found by CONTENT — an OpenVEX document names its own context — so no
// asset naming convention is required of a producer.
//
// Read as PUBLISHED documents (vexjoin.ParsePublished), never as source
// decisions: a release's statement names the shipped artifact and
// decides the dependency inside it, and repeats one decision once per
// artifact it ships. The join is at the grain of the release — a
// finding is triaged when any of these documents decides its triple,
// whichever product the statement names. A statement that cannot join
// is logged by name and the read carries on: a stranger's document may
// speak about things this join does not scan.
func publishedDecisions(
	ctx context.Context, la *levelArgs, forge gh.Forge, tag string, assets []string, out *command.Latch,
) *vexjoin.Decisions {
	decisions := &vexjoin.Decisions{}

	for _, name := range assets {
		raw, err := forge.Asset(ctx, la.owner, la.name, tag, name)
		if err != nil || !bytes.Contains(raw, []byte("openvex.dev/ns")) {
			continue
		}

		unjoinable, perr := vexjoin.ParsePublished(decisions, raw, name)
		if perr != nil {
			out.Logf("level: triage document %s unreadable: %v", name, perr)

			continue
		}

		logUnjoinable(unjoinable, out)
	}

	return decisions
}

// logUnjoinable names each published statement the join could not
// read, one line apiece — shared by both surfaces so a stream and a
// release report an unusable statement in the same words.
func logUnjoinable(unjoinable []vexjoin.Unjoinable, out *command.Latch) {
	for _, u := range unjoinable {
		out.Logf("level: triage document %s", u)
	}
}

// gatherSources reads where the release's dependencies were fetched
// from. An inventory records each package's download location, and a
// location the producer serves is one the producer controls.
func (la *levelArgs) gatherSources(ev *level.Evidence, invs map[string][]byte) {
	own := moduleOf(la.owner, la.name)

	for _, raw := range invs {
		for _, pkg := range packagesOf(raw) {
			// A package URL answers this on its own. The purl
			// specification says an absent repository_url qualifier
			// means the ecosystem's DEFAULT public registry — so a bare
			// pkg:golang/… or pkg:cargo/… records a dependency taken
			// straight from upstream, and one carrying repository_url
			// records where the producer actually took it from.
			//
			// That is why this reads purls rather than SPDX download
			// locations: the spec asks where the build fetched from, not
			// that an inventory carry a particular field, and most
			// inventories carry no download location at all.
			where := pkg.source()
			if where == "" {
				continue
			}

			// The inventory names the artifact's own package beside what
			// it depends on. A producer does not fetch its own source
			// from anywhere, so counting it would answer this
			// requirement from a self-reference — which is how one
			// repository read as fully producer-controlled on the
			// strength of a single entry describing itself.
			if pkg.namesModule(own) {
				continue
			}

			// Added to, never replaced. A repository publishing on two
			// surfaces fetched its dependencies from wherever both of
			// them record. Who controls a location is read off the
			// location, so two surfaces that record one agree about it.
			if ev.DependencySources == nil {
				ev.DependencySources = map[string]bool{}
			}

			switch producerControls(where, la.owner) {
			case ownedByProducer:
				ev.DependencySources[where] = true
			case upstreamDefault:
				ev.DependencySources[where] = false
			case unknownHost:
				ev.UnrecognisedSources = append(ev.UnrecognisedSources, where)
			}
		}
	}

	slices.Sort(ev.UnrecognisedSources)
	ev.UnrecognisedSources = slices.Compact(ev.UnrecognisedSources)
}

// packagesOf reads the packages an inventory records, and none of a
// document that does not read as one.
func packagesOf(inventory []byte) []inventoryPackage {
	doc, err := jsonx.DecodeForeign[inventoryPackages](inventory)
	if err != nil {
		return nil
	}

	return doc.Packages
}

// inventoryPackages is the part of an inventory this check reads: each
// package's identity and where it was fetched from. Read as a
// STRUCTURE rather than scanned for values, because the association
// between a package and its location is the whole question — a
// location lifted out of its package cannot be told apart from the
// artifact's own.
type inventoryPackages struct {
	Packages []inventoryPackage `json:"packages"`
}

// inventoryPackage is one package an inventory records.
type inventoryPackage struct {
	Name             string `json:"name"`
	DownloadLocation string `json:"downloadLocation"`
	ExternalRefs     []struct {
		ReferenceLocator string `json:"referenceLocator"`
	} `json:"externalRefs"`
}

// source names where this package was fetched from, or empty when the
// inventory records nothing that says.
func (p inventoryPackage) source() string {
	for _, ref := range p.ExternalRefs {
		purl, ok := strings.CutPrefix(ref.ReferenceLocator, "pkg:")
		if !ok {
			continue
		}

		if _, qualifiers, found := strings.Cut(purl, "?"); found {
			for q := range strings.SplitSeq(qualifiers, "&") {
				if repo, ok := strings.CutPrefix(q, "repository_url="); ok && repo != "" {
					return repo
				}
			}
		}

		// No qualifier: the ecosystem's default public registry, named
		// by the purl's type so a report says which one.
		if ecosystem, _, ok := strings.Cut(purl, "/"); ok && ecosystem != "" {
			return "the default " + ecosystem + " registry"
		}
	}

	switch p.DownloadLocation {
	case "NOASSERTION", "NONE", "git+.":
		return ""
	default:
		return p.DownloadLocation
	}
}

// namesModule reports whether this package IS the artifact rather than
// one of its dependencies.
func (p inventoryPackage) namesModule(own *regexp.Regexp) bool {
	if own.MatchString(p.Name) {
		return true
	}

	for _, ref := range p.ExternalRefs {
		if own.MatchString(ref.ReferenceLocator) {
			return true
		}
	}

	return false
}

// moduleOf matches a name or a locator that names the owner/repo module
// as whole path elements, in whatever case — bounded on both sides, so
// that a dependency whose name merely EXTENDS the module's
// ("acme/widget-utils") is never mistaken for the module itself, while
// its own subpaths and versions ("acme/widget/v2", "acme/widget@v1")
// still match.
func moduleOf(owner, name string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)(?:^|[/:])` + regexp.QuoteMeta(owner+"/"+name) + `(?:[@/?#]|$)`)
}

// forgeHost is the one host this adapter can place namespaces on. On
// it, a namespace either is the producer's or belongs to someone else
// — both answerable. On any other host, ownership cannot be derived
// from a coordinate at all.
const forgeHost = "github.com"

// producerControls reports whether a download location is one the
// producer serves.
//
// The decidable ground is deliberately small. The ecosystem's default
// registry is upstream by definition. On the subject's own forge, the
// namespace segment answers exactly: the producer's namespace is
// theirs, and any other namespace is a location the producer does not
// control. Everywhere else is UNDETERMINED — a producer's private
// mirror and a stranger's server are indistinguishable from a
// coordinate, and a substring match here once handed ownership to any
// URL that happened to carry the producer's name in a path.
func producerControls(location, owner string) ownership {
	lower := strings.ToLower(location)

	// An ecosystem's default registry is upstream by definition: that
	// is what "default" means in the package URL specification.
	if strings.HasPrefix(lower, "the default ") {
		return upstreamDefault
	}

	at := splitLocation(lower)
	if at.host != forgeHost {
		return unknownHost
	}

	namespace, _, _ := strings.Cut(strings.Trim(at.path, "/"), "/")
	if strings.EqualFold(namespace, owner) {
		return ownedByProducer
	}

	return upstreamDefault
}

// hostPath is a download location's address: the host that serves it,
// and the path it is served at.
type hostPath struct {
	host string
	path string
}

// splitLocation breaks a download location into host and path,
// tolerating an absent scheme and a VCS prefix like git+https.
func splitLocation(location string) hostPath {
	if _, address, ok := strings.Cut(location, "://"); ok {
		location = address
	}

	host, path, _ := strings.Cut(location, "/")
	host, _, _ = strings.Cut(host, ":") // drop a port

	return hostPath{host: host, path: path}
}

// ownership is what a run could establish about a dependency source.
type ownership int

const (
	unknownHost ownership = iota
	ownedByProducer
	upstreamDefault
)

// inventorySearch is what looking through a release's assets for its
// dependency inventories came to.
type inventorySearch struct {
	// found is the inventories, by asset name.
	found map[string][]byte
	// unread is every probed asset that could not be read, with the
	// error the forge gave: such an asset might have been the
	// inventory, and only the caller knows whether that matters.
	unread map[string]error
	// stopped is whether the bound ended the search with none found: the
	// assets past it were not looked at, which is not the same as
	// holding nothing.
	stopped bool
}

// inventories finds the release's dependency inventories BY CONTENT:
// SPDX and CycloneDX documents name themselves inside their bytes, so
// a producer may call the file anything — the same rule the digest
// manifest and the triage documents already follow, because a filename
// is a convention and a universal tool cannot require one.
//
// Name-hinted assets are probed first (they are almost always the
// answer and always small); the rest are probed under a bound so this
// search cannot download a whole release of binaries, and hitting the
// bound is logged rather than silently read as absence.
func (la *levelArgs) inventories(
	ctx context.Context, forge gh.Forge, tag string, assets []string, out *command.Latch,
) inventorySearch {
	search := inventorySearch{found: map[string][]byte{}, unread: map[string]error{}}
	ordered := hintedFirst(assets, "spdx", "cyclonedx", "sbom")
	bound := min(len(ordered), maxManifestProbes)
	rest := ordered[bound:]

	la.probe(ctx, forge, tag, ordered[:bound], search)

	if len(search.found) == 0 && len(rest) > 0 {
		out.Logf("level: release %s: stopped looking for an inventory after %d asset(s)", tag, maxManifestProbes)

		search.stopped = true

		return search
	}

	la.probe(ctx, forge, tag, rest, search)

	return search
}

// probe reads each of the assets named, and keeps in search every one
// that is an inventory and every one that could not be read.
func (la *levelArgs) probe(ctx context.Context, forge gh.Forge, tag string, names []string, search inventorySearch) {
	for _, name := range names {
		raw, err := forge.Asset(ctx, la.owner, la.name, tag, name)

		switch {
		case err != nil:
			search.unread[name] = err
		case bytes.Contains(raw, []byte(`"spdxVersion"`)), bytes.Contains(raw, []byte(`"bomFormat"`)):
			search.found[name] = raw
		}
	}
}

// hintedFirst orders a probe by content: assets whose names carry one
// of the hints first, each half in the release's own order. The hint
// decides ORDER, never membership — a document named anything else is
// still found by its bytes. Hints are lower case, and match any case.
func hintedFirst(assets []string, hints ...string) []string {
	var hinted, rest []string

	for _, a := range assets {
		lower := strings.ToLower(a)
		if slices.ContainsFunc(hints, func(hint string) bool { return strings.Contains(lower, hint) }) {
			hinted = append(hinted, a)

			continue
		}

		rest = append(rest, a)
	}

	return append(hinted, rest...)
}

// inventoryPurls reads the package URLs the release's inventories name,
// each once, in order.
func inventoryPurls(invs map[string][]byte) []string {
	named := map[string]bool{}

	for _, raw := range invs {
		//mutants:equivalent boundary_value 59 1 2 any negative count asks for every match
		for _, purl := range purlRE.FindAllString(string(raw), -1) {
			named[purl] = true
		}
	}

	return slices.Sorted(maps.Keys(named))
}

// purlRE finds package URLs in an inventory, whatever document format
// carries them: purl is the one identifier SPDX and CycloneDX share.
var purlRE = regexp.MustCompile(`pkg:[a-zA-Z0-9.+-]+/[^"\s,\]}]+`)

// inventoryCovers reports whether the release publishes an inventory
// that names dependencies. Judged from the document's contents: an
// inventory listing no package inventories nothing.
func inventoryCovers(invs map[string][]byte) bool {
	for _, raw := range invs {
		if purlRE.Match(raw) {
			return true
		}
	}

	return false
}

// releaseSubject is one artifact a release says it published: a file
// its digest manifest pins, or a registry subject its evidence
// manifest names. The two are measured alike; only a file can turn out
// to be an evidence document, because only a file has bytes beside the
// release to read.
type releaseSubject struct {
	// name is the asset's name, or for a registry subject the name its
	// provenance attests joined to its digest — one image name may
	// carry several digests, and each is its own artifact.
	name string
	// digest is bare sha256 hex, the shape the store's door takes.
	digest   string
	registry bool
	// listed is whether the release's asset listing holds this file.
	// Only a listed asset can be read to ask whether it is evidence
	// about the release; a file the digest manifest names and the
	// release does not carry has nothing to read, so no read of it can
	// fail.
	listed bool
}

// releaseRead is what looking for a release to measure came to: its tag,
// the assets it lists and the artifacts it published, or the absence to
// report when there is no release to measure.
type releaseRead struct {
	tag      string
	assets   []string
	subjects []releaseSubject
	missing  string
}

// releaseSubjects finds the release to measure and the artifacts it
// published: the ONE place the level walk learns what a release
// shipped, so the Build and Dependency legs cannot disagree about it.
// The answer is the union of the files the digest manifest pins and
// the registry subjects the release's own evidence manifest names —
// the release's claim, read, never reconstructed from whatever
// provenance happens to exist.
//
// An absence is returned rather than only logged because a dependency
// judgment now says which surfaces it looked at and what was missing on
// each, and "no release" is one of four different facts here — never
// published, unreadable, assets unreadable, or published with nothing
// naming its artifacts.
func (la *levelArgs) releaseSubjects(
	ctx context.Context, forge gh.Forge, out *command.Latch,
) releaseRead {
	tag := la.tag

	if tag == "" {
		tags, err := forge.ReleaseTags(ctx, la.owner, la.name)
		if err != nil {
			out.Logf("level: releases unreadable: %v", err)

			return releaseRead{missing: fmt.Sprintf("this repository's releases could not be listed: %v", err)}
		}

		tag = newestRelease(tags)
	}

	if tag == "" {
		out.Logf("level: this repository has published no release this tool can order")

		return releaseRead{missing: "this repository has published no release this tool can order"}
	}

	listed, err := forge.ReleaseAssets(ctx, la.owner, la.name, tag)
	if err != nil {
		out.Logf("level: release %s: assets unreadable: %v", tag, err)

		return releaseRead{missing: fmt.Sprintf("release %s was found and its assets could not be listed: %v", tag, err)}
	}

	assets := make([]string, 0, len(listed))
	for _, a := range listed {
		assets = append(assets, a.Name)
	}

	files := la.findManifest(ctx, forge, tag, assets, out)
	subjects := make([]releaseSubject, 0, len(files))

	for _, name := range slices.Sorted(maps.Keys(files)) {
		subjects = append(subjects, releaseSubject{
			name: name, digest: files[name], listed: slices.Contains(assets, name),
		})
	}

	subjects = append(subjects, la.registrySubjects(ctx, forge, tag, assets, out)...)

	if len(subjects) == 0 {
		out.Logf("level: release %s: no asset lists artifact digests, so its artifacts cannot be located", tag)

		return releaseRead{missing: fmt.Sprintf(
			"release %s publishes no asset listing artifact digests, so its artifacts cannot be located", tag,
		)}
	}

	return releaseRead{tag: tag, assets: assets, subjects: subjects}
}

// registrySubjects reads what the release published somewhere other
// than its assets, from the release's own evidence manifest — found BY
// CONTENT, as the digest manifest is, and read through
// evidence.Manifest.RegistrySubjects, the reader the assert walk uses.
//
// A release with no evidence manifest, or one in a schema this build
// does not read, contributes none, and the walk says so by name.
// It does not read them back out of the bundles: the level judges the
// newest release only, and an old format there is a release to
// re-cut, not a history to excuse.
//
// A search that stopped at its bound without finding a manifest is not
// "no manifest", and it is not a blind surface either: the evidence
// manifest is one publisher family's format, a stranger's release
// never carries one, and so on any release longer than the bound the
// search always ends there. Its files are judged as before; the walk
// says plainly that registry subjects, if any, are not counted
// (stele#373).
func (la *levelArgs) registrySubjects(
	ctx context.Context, forge gh.Forge, tag string, assets []string, out *command.Latch,
) []releaseSubject {
	search := la.findEvidenceManifest(ctx, forge, tag, assets)
	if search.stopped {
		out.Logf("level: release %s: stopped looking for an evidence manifest after %d of %d asset(s);"+
			" registry subjects, if the release names any, are not counted", tag, maxManifestProbes, len(assets))

		return nil
	}

	if search.manifest == nil {
		out.Logf("level: release %s names no registry subjects (no evidence manifest this build reads)", tag)

		return nil
	}

	listed := search.manifest.RegistrySubjects()

	subjects := make([]releaseSubject, 0, len(listed))
	for _, a := range listed {
		subjects = append(subjects, releaseSubject{
			name: a.Name + "@sha256:" + a.SHA256, digest: a.SHA256, registry: true,
		})
	}

	return subjects
}

// manifestSearch is what looking through a release's assets for its
// evidence manifest came to.
type manifestSearch struct {
	// manifest is the one found, nil when none was.
	manifest *evidence.Manifest
	// stopped is whether the bound ended the search with none found.
	stopped bool
}

// findEvidenceManifest locates the release's evidence manifest BY
// CONTENT: an asset that parses as one. Assets whose names suggest a
// manifest are probed first, and the probe is bounded so this search
// cannot download a whole release of binaries.
func (la *levelArgs) findEvidenceManifest(
	ctx context.Context, forge gh.Forge, tag string, assets []string,
) manifestSearch {
	ordered := hintedFirst(assets, "manifest")
	bound := min(len(ordered), maxManifestProbes)

	for _, a := range ordered[:bound] {
		raw, err := forge.Asset(ctx, la.owner, la.name, tag, a)
		if err != nil {
			continue
		}

		if doc, err := evidence.Parse(raw); err == nil {
			return manifestSearch{manifest: doc}
		}
	}

	return manifestSearch{stopped: len(ordered[bound:]) > 0} // the caller says what that means
}

// findManifest locates the release's digest manifest BY CONTENT: an
// asset whose lines parse as sha256sum records. Names are conventions
// and a universal tool cannot require one.
func (la *levelArgs) findManifest(
	ctx context.Context, forge gh.Forge, tag string, assets []string, out *command.Latch,
) map[string]string {
	bound := min(len(assets), maxManifestProbes)

	for _, a := range assets[:bound] {
		raw, err := forge.Asset(ctx, la.owner, la.name, tag, a)
		if err != nil {
			continue
		}

		if got := parseDigestManifest(string(raw)); len(got) > 0 {
			return got
		}
	}

	if len(assets[bound:]) > 0 {
		out.Logf("level: release %s: stopped looking for a digest manifest after %d asset(s)", tag, maxManifestProbes)
	}

	return nil
}

// parseDigestManifest reads sha256sum records, returning name→digest.
// A document with any non-conforming line is not a manifest: partial
// parsing would invent a subject set.
func parseDigestManifest(text string) map[string]string {
	out := map[string]string{}

	for raw := range strings.Lines(text) {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) != 2 || !sha256HexRE.MatchString(fields[0]) {
			return nil
		}

		out[strings.TrimPrefix(fields[1], "*")] = fields[0]
	}

	return out
}

// newestRelease picks the highest released version by semver, never
// whichever the listing happened to return first.
func newestRelease(tags []string) string {
	var (
		best   *semver.Version
		newest string
	)

	for _, t := range tags {
		v, err := semver.NewVersion(t)
		if err != nil {
			continue
		}

		if best == nil || v.GreaterThan(best) {
			best, newest = v, t
		}
	}

	return newest
}

// measurer builds the cryptographic boundary. No flag is required: a
// root resolves through TUF from the anchor pinned in this binary.
//
//nolint:ireturn // the boundary IS an interface — a caller able to name a concrete verifier could name a gating one
func (la *levelArgs) measurer(ctx context.Context, e *levelEnv) (verify.Measurer, error) {
	rootJSON, err := la.root.Resolve(ctx, e.ResolveTrustedRoot)
	if err != nil {
		return nil, fmt.Errorf("no trust material could be resolved: %w", err)
	}

	bv, err := e.NewBundleVerifier(rootJSON)
	if err != nil {
		return nil, fmt.Errorf("the verifier could not be built: %w", err)
	}

	m, ok := bv.(verify.Measurer)
	if !ok {
		return nil, errors.New("this verifier cannot measure without an identity")
	}

	return m, nil
}
