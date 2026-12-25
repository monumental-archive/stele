// The derive verb: argument surface for the derivation modes. `derive
// version` reads a git history and reports the release its conventional
// commits call for — the decision every other release step waits on.

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"

	"github.com/monumental-archive/stele/internal/convcommit"
	"github.com/monumental-archive/stele/internal/derive"
	"github.com/monumental-archive/stele/internal/jsonx"
)

// deriveVersion is the mode's name in the dispatch vocabulary.
const deriveVersion = "version"

// deriveHistory is the history a version decision reads. Narrow on
// purpose: the decision never writes, never networks, and never
// touches the ledger, and an interface that could is one that will. The
// one forge read this verb can make goes through env.newClient, so no
// history read can grow into one by accident.
type deriveHistory interface {
	Tags(ctx context.Context, ref string) ([]string, error)
	AllTags(ctx context.Context) ([]string, error)
	Commits(ctx context.Context, from, to string, paths ...string) ([]string, error)
	Message(ctx context.Context, rev string) (string, error)
	CommitTime(ctx context.Context, rev string) (string, error)
	PathsBetween(ctx context.Context, from, to string, pathspecs ...string) ([]string, error)
	FileAt(ctx context.Context, rev, path string) (content []byte, found bool, err error)
}

// derived is one reading of a history: the base, the range, and the
// decision they produce. Both modes take it from here rather than each
// deriving its own, because notes describing a different release than
// the one being cut is exactly what two independent readings drift into.
type derived struct {
	history  deriveHistory
	base     derive.Base
	decision derive.Decision
	commits  []convcommit.Commit
	ref      string

	// records are the compatibility records the decision was measured
	// against, nil where the caller declared none.
	records []derive.Record
}

// date reads the release date from the ref being released.
//
// Never a wall clock: a renderer that reads the time renders a different
// document every run, and the release date IS the date of what is
// released.
//
// And normalised to UTC, which is not pedantry. Git records the
// committer's own offset, so the calendar date inside that timestamp is
// the date where the committer was sitting: a commit made at
// 2026-08-16T03:30+05:00 is 2026-08-15T22:30Z, and reading its leading
// characters dates the release a day later than the rest of the world
// saw it. Measured against a published changelog, which is how it was
// found. One instant, one date, wherever it was authored.
func (d *derived) date(ctx context.Context) (string, error) {
	stamp, err := d.history.CommitTime(ctx, d.ref)
	if err != nil {
		return "", err
	}

	at, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return "", fmt.Errorf("derive: %s reported no usable commit date (%q): %w", d.ref, stamp, err)
	}

	return at.UTC().Format(time.DateOnly), nil
}

// deriveArgs is everything the modes that read a history take.
type deriveArgs struct {
	gitDir    string
	ref       string
	prefix    string
	votes     voteFlags
	paths     string
	records   lineFlag
	releaseAs string
	repo      string
	zeroX     bool

	// What one mode reads beyond the flags above; the others leave theirs
	// empty. notes is nil in a mode that renders none.
	notes *notesArgs
	bump  bumpArgs
	plan  planArgs
}

// deriveCommand declares `stele derive <mode>`. Four modes read a git
// history through one argument surface; every other mode reads its own
// inputs.
func deriveCommand() *command {
	shared := func(
		mode string, register func(*flag.FlagSet, *deriveArgs), run historyRun, about string,
	) *command {
		return &command{name: mode, about: about, run: func(ctx context.Context, e *env, args []string) error {
			da, err := parseDeriveArgs(e, mode, register, args)
			if err != nil {
				return err
			}

			return run(ctx, e, da)
		}}
	}

	return &command{
		name: verbDerive, noun: nounMode, about: `turn facts into claims; modes:`,
		subs: []*command{
			shared(deriveVersion, registerVersionFlags, historyLines(runDeriveVersion),
				`the release this history's conventional commits call
for, measured within one tag namespace; a line lost
from a file --compat-record names asks for a major
whatever the commits say; --release-as declares a
version instead, judged against the derived base and
the names the namespace has taken`),
			shared(deriveNotes, registerNotesFlags, historyLines(runDeriveNotes),
				`that release's changelog section, in the Keep a
Changelog shape, printed or spliced into a file`),
			shared(deriveBump, registerBumpFlags, historyLines(runDeriveBump),
				`that release's version written into the tree's version
mirrors (Cargo workspace or single-crate version,
internal path-dependency constraints, CITATION.cff),
parsed and re-read, never pattern-matched; --check
instead asserts the mirrors carry the released version`),
			shared(deriveReleasePlan, registerReleasePlanFlags, historyPlan,
				`the release decisions as one document a forge
executor runs: the version, the notes, the commit's
contents, the branch it lands on and the tag that
follows — safe to compute twice, and --prepare writes
the tree it names`),
			{name: deriveCommit, run: deriveCommitCmd, about: `how this engine reads one commit message, from a file
and with no repository: its type and scope, whether it
declares a break and the bump it votes for, before the
0.x rule; a message that is not conventional is an
answer, and says why`},
			{name: deriveSBOM, run: deriveSBOMCmd, about: `an artifact's inventory (SPDX 2.3), from one of three
sources: the shipped binaries' embedded module lists
(stamped with the released commit, --expect-revision),
a Cargo package's own resolved closure scoped to the
target it was built for, or an aggregation of
per-artifact documents into the release view — which is
folded from them, never derived a second time`},
			{name: deriveFacts, run: deriveFactsCmd, about: `the OCI image metadata one release asserts on its
images: provenance from the released commit and the
forge, editorial with derived defaults, licence
validated as an SPDX expression and shipped canonical`},
			{name: deriveVEX, run: deriveVEXCmd, about: `this release's coverage document: every shipped
inventory scanned, every finding joined to the recorded
decisions by exact (advisory, package, version), and a
refusal when a gate-class finding has no decision; the
base-layer ecosystems and the author are the assert
policy's, and --inventories finds the documents itself`},
			{name: deriveClaims, run: deriveClaimsCmd, about: `the control claims for one branch, matched by RULE
CONTENT against the forge's live enforcement state
through the policy's declared table; a lapsed control
is absent, an unreadable one refuses`},
			{name: deriveVEXSubjects, run: deriveVEXSubjectsCmd, about: `the signing plan for VEX decisions: per decision,
which published releases it reaches and the subjects
a claim about it is signed over — the assert engine's
own inventory walk and join, read from the other
direction — or why it is refused; with
--unsigned-only, the decisions the store already holds
are omitted (exit 4 when the store cannot be read)`},
			{name: deriveSignerDigest, run: deriveSignerDigestCmd, about: `the one commit a workflow tree pins its trusted
signer at, read from the job-level uses: lines the
platform runs; the signer is the policy's, a tree
pinning none or two refuses`},
			{name: deriveSubjects, run: deriveSubjectsCmd, about: `the digests a build's provenance names: every asset
the class's planned legs must produce, present exactly
once and nothing unplanned, as sha256 lines flat and
grouped by leg — or a registry class's image digests`},
			{name: deriveInventories, run: deriveInventoriesCmd, about: `a release's every inventory in one call: the plans
judged as assert plans judges them, one document per
judged entry and the release view folded from them, or
the shipped binaries' own, or the forge's dependency
graph for a tree tracking no manifest — and the list of
documents the release decision covers on stdout`},
			{name: deriveInventoryPlan, run: deriveInventoryPlanCmd, about: `a build leg's inventory plan, the document
assert plans judges, by the kind the class declares in
the policy: one entry per packaged crate, or one
per variant cell, named under the class's planned prefix`},
			{name: derivePopulation, run: derivePopulationCmd, about: `the population every assert target walks, printed:
each member's resolved tracks and the reconciliation
by name; exit 1 when roster and listing disagree, 4
when the listing cannot be read. With --repo and
--tracks: is it a member, and do the tracks match`},
			{name: deriveClasses, run: deriveClassesCmd, about: `the evidence classes a release request declares: each
requested class validated against the policy's
evidence.classes and expanded as its declares say,
printed as classes=<list> and each declared output`},
		},
	}
}

// historyRun is what one mode does with the history arguments it was
// given.
type historyRun func(ctx context.Context, e *env, da *deriveArgs) error

// historyLines is the run of a mode that reports lines on stdout.
func historyLines(run func(ctx context.Context, e *env, da *deriveArgs, out *latch) error) historyRun {
	return func(ctx context.Context, e *env, da *deriveArgs) error {
		return e.lines(func(out *latch) error { return run(ctx, e, da, out) })
	}
}

// historyPlan is the plan's run. It writes a document, so it owns stdout
// the way every other document mode does: the payload alone when no
// --out is named.
func historyPlan(ctx context.Context, e *env, da *deriveArgs) error {
	return e.document(da.plan.out,
		func(doc io.Writer, log *latch) error { return runDeriveReleasePlan(ctx, e, da, doc, log) })
}

// deriveSBOMCmd runs `stele derive sbom`: it reads binaries, not a git
// history.
func deriveSBOMCmd(ctx context.Context, e *env, args []string) error {
	sa, err := parseSBOMArgs(e, args)
	if err != nil {
		return err
	}

	return e.document(sa.out,
		func(doc io.Writer, log *latch) error { return runDeriveSBOM(ctx, e, sa, doc, log) })
}

// deriveFactsCmd runs `stele derive facts`: it reads a named checkout
// and the forge, and reports key=value lines rather than a document.
func deriveFactsCmd(ctx context.Context, e *env, args []string) error {
	fa, err := parseFactsArgs(e, args)
	if err != nil {
		return err
	}

	return e.lines(func(out *latch) error { return runDeriveFacts(ctx, e, fa, out) })
}

// deriveVEXCmd runs `stele derive vex`: it scans inventories and renders
// a document.
func deriveVEXCmd(ctx context.Context, e *env, args []string) error {
	va, err := parseVEXArgs(e, args)
	if err != nil {
		return err
	}

	return e.document(va.out,
		func(doc io.Writer, log *latch) error { return runDeriveVEX(ctx, e, va, doc, log) })
}

// deriveClaimsCmd runs `stele derive claims`: it reads the forge, not a
// git history — no --git-dir and no range.
func deriveClaimsCmd(ctx context.Context, e *env, args []string) error {
	ca, err := parseClaimsArgs(e, args)
	if err != nil {
		return err
	}

	return e.document(ca.out,
		func(doc io.Writer, log *latch) error { return runDeriveClaims(ctx, e, ca, doc, log) })
}

// deriveVEXSubjectsCmd runs `stele derive vex-subjects`. It walks the
// org's published inventories rather than local ones: which releases a
// decision reaches is a fact about what is published, so it shares the
// assert engine's walk.
func deriveVEXSubjectsCmd(ctx context.Context, e *env, args []string) error {
	va, err := parseVEXSubjectsArgs(e, args)
	if err != nil {
		return err
	}

	return e.document(va.out,
		func(doc io.Writer, log *latch) error { return runDeriveVEXSubjects(ctx, e, va, doc, log) })
}

// deriveSignerDigestCmd runs `stele derive signer-digest`: it reads a
// workflow tree, not a history — the one commit the tree pins its
// trusted signer at.
func deriveSignerDigestCmd(_ context.Context, e *env, args []string) error {
	sa, err := parseSignerDigestArgs(e, args)
	if err != nil {
		return err
	}

	return e.document("", func(doc io.Writer, log *latch) error { return runDeriveSignerDigest(sa, doc, log) })
}

// deriveSubjectsCmd runs `stele derive subjects`: it reads a directory
// of built assets against the planned legs — no history, no forge, no
// document, lines.
func deriveSubjectsCmd(_ context.Context, e *env, args []string) error {
	sa, err := parseSubjectsArgs(e, args)
	if err != nil {
		return err
	}

	return e.lines(func(out *latch) error { return runDeriveSubjects(sa, out) })
}

// deriveInventoriesCmd runs `stele derive inventories`: a release's
// every inventory in one call.
func deriveInventoriesCmd(ctx context.Context, e *env, args []string) error {
	ia, err := parseReleaseInventoriesArgs(e, args)
	if err != nil {
		return err
	}

	return e.document("",
		func(doc io.Writer, log *latch) error { return runDeriveInventories(ctx, e, ia, doc, log) })
}

// deriveInventoryPlanCmd runs `stele derive inventory-plan`: it reads a
// build leg's own outputs and the class's planned prefix, and writes the
// plan `assert plans` judges.
func deriveInventoryPlanCmd(_ context.Context, e *env, args []string) error {
	pa, err := parseInventoryPlanArgs(e, args)
	if err != nil {
		return err
	}

	return e.document(pa.out,
		func(doc io.Writer, log *latch) error { return runDeriveInventoryPlan(pa, doc, log) })
}

// derivePopulationCmd runs `stele derive population`: it prints the set
// every assert target enumerates through, with its own exit codes: 1
// disagreement, 4 blind.
func derivePopulationCmd(ctx context.Context, e *env, args []string) error {
	pa, err := parsePopulationArgs(e, args)
	if err != nil {
		return err
	}

	return runDerivePopulation(ctx, e, pa)
}

// lines runs one mode that reports key=value lines, or the text it was
// asked for, on stdout.
func (e *env) lines(run func(out *latch) error) error {
	out := &latch{w: e.stdout}

	return out.outcome(run(out))
}

// document runs one mode that writes its own document, and decides who
// owns stdout. When the document is going there (no --out), progress
// moves to stderr: a caller piping the payload into a job output must
// receive the payload and nothing else, and a progress line in the
// middle of a JSON document is a corruption that only shows up in
// production. When the document has a file of its own, progress keeps
// stdout.
func (e *env) document(docPath string, run func(doc io.Writer, log *latch) error) error {
	//mutants:equivalent conditional_binary 20 == <= no string sorts before the empty one
	out := e.progress(docPath == "")

	return out.outcome(run(e.stdout, out))
}

// outcome is how a mode that wrote through l and returned err ended: a
// broken stream is an output failure whatever else happened, because
// what the mode had to say was not all said.
func (l *latch) outcome(err error) error {
	if l.err != nil {
		return asOutput(l.err)
	}

	return err
}

// parseDeriveArgs reads the flag surface: the flags every history mode
// takes, and the ones register declares for this mode.
func parseDeriveArgs(
	e *env, mode string, register func(*flag.FlagSet, *deriveArgs), args []string,
) (*deriveArgs, error) {
	da := &deriveArgs{}

	fs := flag.NewFlagSet("stele derive "+mode, flag.ContinueOnError)
	fs.StringVar(&da.gitDir, "git-dir", "", "local clone with full history and tags fetched (required)")
	fs.StringVar(&da.ref, "ref", "HEAD", "revision the release would be cut from")
	fs.StringVar(&da.prefix, "tag-prefix", derive.DefaultTagPrefix,
		"tag namespace to release within; one history may carry several")
	fs.StringVar(&da.paths, "paths", "",
		"comma-separated paths this component owns; only commits touching them count. "+
			"One history releasing several components needs this, or each derives the others' changes")
	da.votes.register(fs)
	fs.Var(&da.records, "compat-record",
		"git `pathspec` naming tracked files that record what this component promises, one promise a line; "+
			"a line the last release recorded and --ref no longer holds asks for a major. Repeatable")
	fs.StringVar(&da.releaseAs, "release-as", "",
		"release this exact version instead of the derived one; refused unless it is an increase over the "+
			"derived base and a name the namespace has not taken. The decision reports as declared")
	fs.BoolVar(&da.zeroX, "zero-major-bumps-minor", true,
		"below 1.0.0, raise the minor for a breaking change rather than declaring 1.0.0")

	register(fs, da)

	if err := e.parse(fs, args); err != nil {
		return nil, err
	}

	if err := da.check(); err != nil {
		return nil, usageOf(fs.Name(), err)
	}

	return da, nil
}

// registerVersionFlags declares what `derive version` reads beyond the
// shared flags.
func registerVersionFlags(fs *flag.FlagSet, da *deriveArgs) {
	fs.StringVar(&da.repo, "repo", "",
		"owner/name to ask which release hangs on the previous tag; the previous block reports the "+
			"release and where its assets live. Omitted, the tag is still reported and the block says "+
			"plainly that no forge was asked — never that the tag carries nothing")
}

// registerNotesFlags declares the conventions a changelog section is
// rendered under.
func registerNotesFlags(fs *flag.FlagSet, da *deriveArgs) {
	da.notes = &notesArgs{}

	fs.StringVar(&da.notes.groups, "groups", "feat=Added,fix=Fixed,perf=Changed,docs=Documentation",
		"comma-separated type=Heading pairs, scoped keys like chore(deps)=Deps win over the bare type;"+
			" a type with no heading writes no entry, and an explicit empty heading (chore(canon)=)"+
			" declares silence for exactly that key while the bare type keeps its heading")
	fs.StringVar(&da.notes.order, "group-order", "Breaking,Added,Changed,Fixed,Documentation",
		"headings in the order they render; rendering never depends on map order")
	fs.StringVar(&da.notes.breaking, "breaking-group", "Breaking",
		"heading every break is listed under; empty lists a breaking commit under its type alone")
	fs.StringVar(&da.notes.compareURL, "compare-url", "",
		"URL prefix a <previous>...<version> range appends to; empty renders plain text")
	fs.StringVar(&da.notes.releaseURL, "release-url", "",
		"URL prefix a lone tag appends to, used for a first release")
	fs.StringVar(&da.notes.pullURL, "pull-url", "", "URL prefix a pull request number appends to")
	fs.StringVar(&da.notes.date, "date", "",
		"release date; defaults to the committer date of --ref, never a wall clock")
	fs.StringVar(&da.notes.changelog, "changelog", "",
		"changelog to splice the section into, above its newest section; empty prints instead")
}

// registerReleasePlanFlags declares what the plan reads: it renders the
// notes, so it takes their conventions beside its own.
func registerReleasePlanFlags(fs *flag.FlagSet, da *deriveArgs) {
	registerNotesFlags(fs, da)
	registerPlanFlags(fs, &da.plan)
}

// registerBumpFlags declares how the version mirrors are rewritten or
// judged.
func registerBumpFlags(fs *flag.FlagSet, da *deriveArgs) {
	fs.BoolVar(&da.bump.check, "check", false,
		"assert every mirror carries the version last released, rewriting nothing; "+
			"the drift gate a CI run holds between releases. Mirrors carrying exactly "+
			"the version this range derives are the release being cut (check=pending), "+
			"not drift")
	fs.StringVar(&da.bump.date, "date", "",
		"release date for CITATION.cff's date-released; defaults to the committer date of --ref, never a wall clock")
	fs.StringVar(&da.bump.expect, "expect", "",
		"with --check: hold the mirrors against this stated version instead of the last release; history "+
			"is not read, so --git-dir need only be the tree")
	fs.StringVar(&da.bump.manifestDir, "manifest-dir", "",
		"with --check: judge the Cargo package at this directory (relative to --git-dir), its version "+
			"resolved by Cargo's inheritance rule; the root's mirrors are still held to agree")
}

// check refuses a run that does not state its inputs, or states two
// that contradict each other.
func (da *deriveArgs) check() error {
	//mutants:equivalent conditional_binary 5 == <= no string sorts before the empty one
	if da.gitDir == "" {
		return errors.New("--git-dir is required")
	}

	if err := da.bump.refusal(); err != nil {
		return err
	}

	// A break a record shows is printed whether or not a commit names it,
	// so where notes are rendered there has to be somewhere to print it.
	//mutants:equivalent conditional_binary 24 > != no length is negative
	//mutants:equivalent conditional_binary 47 == <= no string sorts before the empty one
	if da.notes != nil && len(da.records) > 0 && da.notes.breaking == "" {
		return errors.New("--compat-record needs a --breaking-group: a break it measures prints under that heading")
	}

	//mutants:equivalent conditional_binary 5 != > no string sorts before the empty one
	if da.repo != "" && !strings.Contains(da.repo, "/") {
		return errors.New("--repo must be owner/name")
	}

	return nil
}

// voteFlags is which commit types raise the minor and which release
// nothing: declared and read one way by every mode that takes a
// commit's vote, so no two of them can answer differently by default.
type voteFlags struct {
	minor  string
	silent string
}

// register declares the two lists.
func (v *voteFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&v.minor, "minor-types", "feat", "comma-separated commit types that raise the minor")
	fs.StringVar(&v.silent, "silent-types", "chore,ci,docs,style,test",
		"comma-separated commit types that release nothing; every other type is a patch")
}

// rules builds the conventions the lists state.
func (v *voteFlags) rules(zeroMajorBumpsMinor bool) (derive.Rules, error) {
	return derive.NewRules(splitTypes(v.minor), splitTypes(v.silent), zeroMajorBumpsMinor)
}

// splitTypes reads a comma-separated type list, dropping the empty
// string a bare "" or a trailing comma would otherwise contribute.
func splitTypes(s string) []string {
	var out []string

	for part := range strings.SplitSeq(s, ",") {
		//mutants:equivalent conditional_binary 36 != > no string sorts before the empty one
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}

	return out
}

// deriveRelease is the whole derivation: find the namespace's latest
// release, read the commits since it, and decide what they call for.
func deriveRelease(ctx context.Context, e *env, da *deriveArgs, out *latch) (*derived, error) {
	rules, err := da.votes.rules(da.zeroX)
	if err != nil {
		return nil, err
	}

	history, err := e.openDeriveGit(ctx, da.gitDir)
	if err != nil {
		return nil, err
	}

	tags, err := history.Tags(ctx, da.ref)
	if err != nil {
		return nil, err
	}

	base := derive.LatestTag(da.prefix, tags)

	// Named, never merely dropped: a base reached by ignoring tags is
	// not the same fact as a base with nothing to ignore, and a reader
	// of a clean run must not have to guess which they got.
	for _, skipped := range base.Skipped {
		out.logf("skipped %q: in the %q namespace but not a version", skipped, da.prefix)
	}

	from := ""
	if base.Version != nil {
		from = derive.Tag(da.prefix, base.Version)
	}

	commits, err := readRange(ctx, history, from, da, out)
	if err != nil {
		return nil, err
	}

	records, err := readRecords(ctx, history, from, da)
	if err != nil {
		return nil, err
	}

	// A namespace with no release starts from 0.0.0, so a first feature
	// lands on 0.1.0. Stated here rather than defaulted inside the
	// engine: "never released" and "released 0.0.0" are different facts,
	// and only the caller knows which one it is looking at.
	start := base.Version
	if start == nil {
		start = derive.Unreleased()

		out.logf("no release in the %q namespace; deriving the first one", da.prefix)
	}

	decision, err := rules.Decide(start, commits, records)
	if err != nil {
		return nil, err
	}

	out.logf("base %s, %d commit(s) in range", start, len(commits))

	//mutants:equivalent conditional_binary 5 != > no string sorts before the empty one
	if da.releaseAs != "" {
		if decision, err = declare(ctx, da, history, decision, out); err != nil {
			return nil, err
		}
	}

	return &derived{
		history: history, base: base, decision: decision, commits: commits, ref: da.ref, records: records,
	}, nil
}

// declare judges the caller's declared version against the derivation.
// The names already taken come from every tag in the repository, not
// from the ones this ref descends from: reachability is the right
// question for measuring a range and the wrong one for minting a name
// (gitrepo.AllTags).
func declare(
	ctx context.Context, da *deriveArgs, history deriveHistory, decision derive.Decision, out *latch,
) (derive.Decision, error) {
	version, err := semver.StrictNewVersion(da.releaseAs)
	if err != nil {
		return derive.Decision{}, fmt.Errorf("derive: --release-as %q: %w", da.releaseAs, err)
	}

	all, err := history.AllTags(ctx)
	if err != nil {
		return derive.Decision{}, err
	}

	namespace := derive.ReadNamespace(da.prefix, all)

	// Named for the same reason LatestTag's are: a name checked against
	// a set something was quietly dropped from is a weaker check than
	// the reader is being shown.
	for _, tag := range namespace.Skipped {
		out.logf("skipped %q: in the %q namespace but not a version", tag, da.prefix)
	}

	declared, err := decision.Declare(version, namespace.Versions())
	if err != nil {
		return derive.Decision{}, err
	}

	out.logf("declared %s over the derived base %s", version, declared.Base())

	return declared, nil
}

// runDeriveVersion reports the decision.
func runDeriveVersion(ctx context.Context, e *env, da *deriveArgs, out *latch) error {
	d, err := deriveRelease(ctx, e, da, out)
	if err != nil {
		return err
	}

	previous, err := resolvePrevious(ctx, e, da, d.base, out)
	if err != nil {
		return err
	}

	return reportVersion(da.prefix, d, previous, out)
}

// resolvePrevious states the release this range was measured from,
// and — when the caller named a repository — what the forge hangs on
// its tag.
//
// The tag half is free: the base resolution already found it. The
// forge half exists because the alternative is every consumer
// re-deriving it, which is what the canon's pgrx upgrade derivation
// did in bash, three assumptions deep, wrong on each of them for an
// imported repository (.github#762, #780).
//
// A forge that answers with an error REFUSES the run rather than
// reporting no release. The caller asked; a run that swallowed the
// failure would publish "there is no previous release" as a derived
// fact when what happened was that nobody could see.
func resolvePrevious(
	ctx context.Context, e *env, da *deriveArgs, base derive.Base, out *latch,
) (*derive.Previous, error) {
	previous := derive.PreviousOf(base)

	//mutants:equivalent conditional_binary 25 == <= no string sorts before the empty one
	if !previous.Exists || da.repo == "" {
		return &previous, nil
	}

	owner, name, _ := strings.Cut(da.repo, "/")

	release, found, err := e.newClient().ReleaseByTag(ctx, owner, name, previous.Tag)
	if err != nil {
		return nil, fmt.Errorf("derive version: the release on %s: %w", previous.Tag, err)
	}

	previous.ForgeAsked = true

	if !found {
		out.logf("no release hangs on %s; the previous artifacts are not this tag's", previous.Tag)

		return &previous, nil
	}

	previous.Release = &derive.ForgeRelease{
		ID: release.ID, Name: release.Name, URL: release.URL,
		Assets: make([]derive.ForgeAsset, 0, len(release.Assets)),
	}

	for _, asset := range release.Assets {
		previous.Release.Assets = append(previous.Release.Assets,
			derive.ForgeAsset{Name: asset.Name, URL: asset.URL})
	}

	return &previous, nil
}

// readRange reads the commits a release would cover: those from the base
// to the ref, every one whose message is conventional.
func readRange(
	ctx context.Context, history deriveHistory, from string, da *deriveArgs, out *latch,
) ([]convcommit.Commit, error) {
	revs, err := history.Commits(ctx, from, da.ref, splitTypes(da.paths)...)
	if err != nil {
		return nil, err
	}

	commits := make([]convcommit.Commit, 0, len(revs))

	for _, rev := range revs {
		message, err := history.Message(ctx, rev)
		if err != nil {
			return nil, err
		}

		// Parse refuses for one reason: the message is not conventional.
		commit, err := convcommit.Parse(message)
		if err != nil {
			continue
		}

		commits = append(commits, commit)
	}

	// Counted and reported rather than silently dropped. A break stated
	// only in prose is invisible to every implementation of this format,
	// so the honest thing is to say how much prose was in the range.
	prose := len(revs) - len(commits)
	//mutants:equivalent conditional_binary 5 > != no more commits are kept than were read
	if prose > 0 {
		out.logf("%d commit(s) in the range are not conventional and cast no vote", prose)
	}

	return commits, nil
}

// reportVersion renders the decision.
//
// What the range was measured from is reported FIRST and
// unconditionally, before the branch on whether anything releases: the
// previous release, and the compatibility records where the caller
// declared any. They are the derivation's input, not its outcome, the
// same facts whether or not the range calls for a release, and a consumer
// that had to run one to learn them would be back to guessing.
//
// Each is one line of JSON, the shape `derive facts` established for a
// value a caller decodes rather than reads. One encoded value rather than
// a spray of flat keys, because the distinctions it carries are
// structural: a first release has no version and no tag, and flat keys
// can only spell that as empty strings — the very thing a consumer would
// then have to interpret.
func reportVersion(prefix string, d *derived, previous *derive.Previous, out *latch) error {
	type measured struct {
		key   string
		value any
	}

	input := []measured{{key: "previous", value: previous}}
	if d.records != nil {
		input = append(input, measured{key: "records", value: d.records})
	}

	for _, m := range input {
		encoded, err := jsonx.Marshal(m.value)
		//mutants:unreachable branch_condition 3 err\s!=\snil false jsonx.Marshal cannot fail on strings, ints and bools
		if err != nil {
			return fmt.Errorf("derive version: %w", err)
		}

		out.logf("%s=%s", m.key, encoded)
	}

	decision := d.decision

	next, releases := decision.Next()
	if !releases {
		out.logf("release=false")
		out.logf("nothing to release: no version-bumping commits since %s", decision.Base())

		return nil
	}

	// Requested and applied are both stated. They differ exactly when a
	// 0.x line absorbed a breaking change into its minor, or when a
	// human declared the number, and a reader told only the applied
	// bump would conclude the range asked for it.
	switch {
	case decision.Declared():
		out.logf("bump=%s (declared; the range requested %s)", decision.Applied(), decision.Requested())
	//mutants:equivalent conditional_binary 7 != > the 0.x rule only ever lowers a bump
	case decision.Requested() != decision.Applied():
		out.logf("bump=%s (requested %s, absorbed by the 0.x rule)", decision.Applied(), decision.Requested())
	default:
		out.logf("bump=%s", decision.Applied())
	}

	out.logf("declared=%t", decision.Declared())
	out.logf("release=true")
	out.logf("version=%s", next)
	out.logf("tag=%s", derive.Tag(prefix, next))

	return nil
}
