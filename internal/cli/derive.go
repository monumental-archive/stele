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
	"os"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"

	"github.com/monumental-archive/stele/internal/convcommit"
	"github.com/monumental-archive/stele/internal/derive"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/jsonx"
)

// deriveVersion is the mode's name in the dispatch vocabulary.
const deriveVersion = "version"

// notesRefUnused is passed to gitrepo.Open because the ledger is not
// this verb's business; the history reads never touch it.
const notesRefUnused = "refs/notes/commits"

// The derive-side effect seam, swapped only by tests — the same pattern
// as the verify and emit seams.
//
//nolint:gochecknoglobals // test seam, written only by test setup
var openDeriveGit = func(dir string) (deriveHistory, error) {
	return gitrepo.Open(context.TODO(), dir, notesRefUnused)
}

// The forge seam for the ONE question this verb asks a network:
// which release hangs on the previous tag. Asked only when the caller
// names a repository, so an unflagged run stays the offline
// derivation it has always been.
//
// Concrete, like the claims and facts seams: tests point it at their
// own server, which exercises the real decode and the real
// absent-release answer rather than a stub's opinion of them.
//
//nolint:gochecknoglobals // test seam, written only by test setup
var newReleaseClient = func() *gh.Client {
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GH_TOKEN")
	}

	return gh.New(token)
}

// deriveHistory is the history a version decision reads. Narrow on
// purpose: the decision never writes, never networks, and never
// touches the ledger, and a seam that could is a seam that will. The
// one forge read this verb can make is a separate seam above, so no
// history read can grow into one by accident.
type deriveHistory interface {
	Tags(ctx context.Context, ref string) ([]string, error)
	AllTags(ctx context.Context) ([]string, error)
	Commits(ctx context.Context, from, to string, paths ...string) ([]string, error)
	Message(ctx context.Context, rev string) (string, error)
	CommitTime(ctx context.Context, rev string) (string, error)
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
func (d *derived) date() (string, error) {
	stamp, err := d.history.CommitTime(context.TODO(), d.ref)
	if err != nil {
		return "", err
	}

	at, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return "", fmt.Errorf("derive: %s reported no usable commit date (%q): %w", d.ref, stamp, err)
	}

	return at.UTC().Format(time.DateOnly), nil
}

// deriveArgs is everything `derive version` reads.
type deriveArgs struct {
	gitDir    string
	ref       string
	prefix    string
	minor     string
	silent    string
	paths     string
	releaseAs string
	repo      string
	zeroX     bool
}

// deriveCommand declares `stele derive <mode>`. Four modes read a git
// history through one argument surface; every other mode reads its own
// inputs, and shares nothing with them but the verb.
func deriveCommand() *command {
	shared := func(mode, about string) *command {
		return &command{name: mode, about: about, oldRun: func(args []string, stdout, stderr io.Writer) int {
			return deriveMode(mode, args, stdout, stderr)
		}}
	}

	return &command{
		name: verbDerive, noun: nounMode, about: `turn facts into claims; modes:`,
		subs: []*command{
			shared(deriveVersion, `the release this history's conventional commits call
for, measured within one tag namespace; --release-as
declares a version instead, judged against the derived
base and the names the namespace has taken`),
			shared(deriveNotes, `that release's changelog section, in the Keep a
Changelog shape, printed or spliced into a file`),
			shared(deriveBump, `that release's version written into the tree's version
mirrors (Cargo workspace or single-crate version,
internal path-dependency constraints, CITATION.cff),
parsed and re-read, never pattern-matched; --check
instead asserts the mirrors carry the released version`),
			shared(deriveReleasePlan, `the release decisions as one document a forge
executor runs: the version, the notes, the commit's
contents, the branch it lands on and the tag that
follows — safe to compute twice, and --prepare writes
the tree it names`),
			{name: deriveSBOM, oldRun: deriveSBOMCmd, about: `an artifact's inventory (SPDX 2.3), from one of three
sources: the shipped binaries' embedded module lists
(stamped with the released commit, --expect-revision),
a Cargo package's own resolved closure scoped to the
target it was built for, or an aggregation of
per-artifact documents into the release view — which is
folded from them, never derived a second time`},
			{name: deriveFacts, oldRun: deriveFactsCmd, about: `the OCI image metadata one release asserts on its
images: provenance from the released commit and the
forge, editorial with derived defaults, licence
validated as an SPDX expression and shipped canonical`},
			{name: deriveVEX, oldRun: deriveVEXCmd, about: `this release's coverage document: every shipped
inventory scanned, every finding joined to the recorded
decisions by exact (advisory, package, version), and a
refusal when a gate-class finding has no decision; the
base-layer ecosystems and the author are the assert
policy's, and --inventories finds the documents itself`},
			{name: deriveClaims, oldRun: deriveClaimsCmd, about: `the control claims for one branch, matched by RULE
CONTENT against the forge's live enforcement state
through the policy's declared table; a lapsed control
is absent, an unreadable one refuses`},
			{name: deriveVEXSubjects, oldRun: deriveVEXSubjectsCmd, about: `the signing plan for VEX decisions: per decision,
which published releases it reaches and the subjects
a claim about it is signed over — the assert engine's
own inventory walk and join, read from the other
direction — or why it is refused; with
--unsigned-only, the decisions the store already holds
are omitted (exit 4 when the store cannot be read)`},
			{name: deriveSignerDigest, oldRun: deriveSignerDigestCmd, about: `the one commit a workflow tree pins its trusted
signer at, read from the job-level uses: lines the
platform runs; the signer is the policy's, a tree
pinning none or two refuses`},
			{name: deriveSubjects, oldRun: deriveSubjectsCmd, about: `the digests a build's provenance names: every asset
the class's planned legs must produce, present exactly
once and nothing unplanned, as sha256 lines flat and
grouped by leg — or a registry class's image digests`},
			{name: deriveInventories, oldRun: deriveInventoriesCmd, about: `a release's every inventory in one call: the plans
judged as assert plans judges them, one document per
judged entry and the release view folded from them, or
the shipped binaries' own, or the forge's dependency
graph for a tree tracking no manifest — and the list of
documents the release decision covers on stdout`},
			{name: deriveInventoryPlan, oldRun: deriveInventoryPlanCmd, about: `a build leg's inventory plan, the document
assert plans judges, by the kind the class declares in
the policy: one entry per packaged crate, or one
per variant cell, named under the class's planned prefix`},
			{name: derivePopulation, oldRun: derivePopulationCmd, about: `the population every assert target walks, printed:
each member's resolved tracks and the reconciliation
by name; exit 1 when roster and listing disagree, 4
when the listing cannot be read. With --repo and
--tracks: is it a member, and do the tracks match`},
			{name: deriveClasses, oldRun: deriveClassesCmd, about: `the evidence classes a release request declares: each
requested class validated against the policy's
evidence.classes and expanded as its declares say,
printed as classes=<list> and each declared output`},
		},
	}
}

// deriveMode runs one of the modes deriveArgs serves.
func deriveMode(mode string, args []string, stdout, stderr io.Writer) int {
	da, na, bump, plan, code := parseDeriveArgs(mode, args, stderr)
	if code != exitOK {
		return code
	}

	// The plan writes a document, so it owns stdout the way every other
	// document mode does: the payload alone when no --out is named.
	if mode == deriveReleasePlan {
		return runDeriveMode(plan.out, stdout, stderr,
			func(doc io.Writer, log *latch) error { return runDeriveReleasePlan(da, na, plan, doc, log) })
	}

	out := &latch{w: stdout}

	return finishDerive(runDerive(mode, da, na, bump, out), out, stderr)
}

// deriveSBOMCmd runs `stele derive sbom`: it reads binaries, not a git
// history.
func deriveSBOMCmd(args []string, stdout, stderr io.Writer) int {
	sa, code := parseSBOMArgs(args, stderr)
	if code != exitOK {
		return code
	}

	return runDeriveMode(sa.out, stdout, stderr,
		func(doc io.Writer, log *latch) error { return runDeriveSBOM(sa, doc, log) })
}

// deriveFactsCmd runs `stele derive facts`: it reads a named checkout
// and the forge, and reports key=value lines rather than a document.
func deriveFactsCmd(args []string, stdout, stderr io.Writer) int {
	fa, code := parseFactsArgs(args, stderr)
	if code != exitOK {
		return code
	}

	out := &latch{w: stdout}

	return finishDerive(runDeriveFacts(fa, out), out, stderr)
}

// deriveVEXCmd runs `stele derive vex`: it scans inventories and renders
// a document.
func deriveVEXCmd(args []string, stdout, stderr io.Writer) int {
	va, code := parseVEXArgs(args, stderr)
	if code != exitOK {
		return code
	}

	return runDeriveMode(va.out, stdout, stderr,
		func(doc io.Writer, log *latch) error { return runDeriveVEX(va, doc, log) })
}

// deriveClaimsCmd runs `stele derive claims`: it reads the forge, not a
// git history — no --git-dir and no range.
func deriveClaimsCmd(args []string, stdout, stderr io.Writer) int {
	ca, code := parseClaimsArgs(args, stderr)
	if code != exitOK {
		return code
	}

	return runDeriveMode(ca.out, stdout, stderr,
		func(doc io.Writer, log *latch) error { return runDeriveClaims(ca, doc, log) })
}

// deriveVEXSubjectsCmd runs `stele derive vex-subjects`. It walks the
// org's published inventories rather than local ones: which releases a
// decision reaches is a fact about what is published, so it shares the
// assert engine's walk.
func deriveVEXSubjectsCmd(args []string, stdout, stderr io.Writer) int {
	va, code := parseVEXSubjectsArgs(args, stderr)
	if code != exitOK {
		return code
	}

	return runVEXSubjectsCmd(va, stdout, stderr)
}

// deriveSignerDigestCmd runs `stele derive signer-digest`: it reads a
// workflow tree, not a history — the one commit the tree pins its
// trusted signer at.
func deriveSignerDigestCmd(args []string, stdout, stderr io.Writer) int {
	sa, code := parseSignerDigestArgs(args, stderr)
	if code != exitOK {
		return code
	}

	return runDeriveMode("", stdout, stderr,
		func(doc io.Writer, log *latch) error { return runDeriveSignerDigest(sa, doc, log) })
}

// deriveSubjectsCmd runs `stele derive subjects`: it reads a directory
// of built assets against the planned legs — no history, no forge, no
// document, lines.
func deriveSubjectsCmd(args []string, stdout, stderr io.Writer) int {
	sa, code := parseSubjectsArgs(args, stderr)
	if code != exitOK {
		return code
	}

	out := &latch{w: stdout}

	return finishDerive(runDeriveSubjects(sa, out), out, stderr)
}

// deriveInventoriesCmd runs `stele derive inventories`: a release's
// every inventory in one call.
func deriveInventoriesCmd(args []string, stdout, stderr io.Writer) int {
	ia, code := parseReleaseInventoriesArgs(args, stderr)
	if code != exitOK {
		return code
	}

	return runDeriveMode("", stdout, stderr,
		func(doc io.Writer, log *latch) error { return runDeriveInventories(ia, doc, log) })
}

// deriveInventoryPlanCmd runs `stele derive inventory-plan`: it reads a
// build leg's own outputs and the class's planned prefix, and writes the
// plan `assert plans` judges.
func deriveInventoryPlanCmd(args []string, stdout, stderr io.Writer) int {
	pa, code := parseInventoryPlanArgs(args, stderr)
	if code != exitOK {
		return code
	}

	return runDeriveMode(pa.out, stdout, stderr,
		func(doc io.Writer, log *latch) error { return runDeriveInventoryPlan(pa, doc, log) })
}

// derivePopulationCmd runs `stele derive population`: it prints the set
// every assert target enumerates through, with its own exit codes: 1
// disagreement, 4 blind.
func derivePopulationCmd(args []string, stdout, stderr io.Writer) int {
	pa, code := parsePopulationArgs(args, stderr)
	if code != exitOK {
		return code
	}

	return runDerivePopulation(pa, stdout, stderr)
}

// finishDerive maps one mode's outcome onto its exit code: a broken
// stream is exitIO, a refusal is exitRefused. Shared so a new mode
// cannot invent a third mapping.
func finishDerive(err error, out *latch, stderr io.Writer) int {
	if out.err != nil {
		return exitIO
	}

	if err != nil {
		if _, werr := fmt.Fprintf(stderr, "%v\n", err); werr != nil {
			return exitIO
		}

		return exitRefused
	}

	return exitOK
}

// parseDeriveArgs reads the flag surface.
func parseDeriveArgs(
	mode string, args []string, stderr io.Writer,
) (*deriveArgs, *notesArgs, *bumpArgs, *planArgs, int) {
	da, na, bump, plan := &deriveArgs{}, &notesArgs{}, &bumpArgs{}, &planArgs{}

	fs := flag.NewFlagSet("stele derive "+mode, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&da.gitDir, "git-dir", "", "local clone with full history and tags fetched (required)")
	fs.StringVar(&da.ref, "ref", "HEAD", "revision the release would be cut from")
	fs.StringVar(&da.prefix, "tag-prefix", derive.DefaultTagPrefix,
		"tag namespace to release within; one history may carry several")
	fs.StringVar(&da.paths, "paths", "",
		"comma-separated paths this component owns; only commits touching them count. "+
			"One history releasing several components needs this, or each derives the others' changes")
	fs.StringVar(&da.minor, "minor-types", "feat", "comma-separated commit types that raise the minor")
	fs.StringVar(&da.silent, "silent-types", "chore,ci,docs,style,test",
		"comma-separated commit types that release nothing; every other type is a patch")
	fs.StringVar(&da.releaseAs, "release-as", "",
		"release this exact version instead of the derived one; refused unless it is an increase over the "+
			"derived base and a name the namespace has not taken. The decision reports as declared")
	fs.BoolVar(&da.zeroX, "zero-major-bumps-minor", true,
		"below 1.0.0, raise the minor for a breaking change rather than declaring 1.0.0")

	if mode == deriveVersion {
		fs.StringVar(&da.repo, "repo", "",
			"owner/name to ask which release hangs on the previous tag; the previous block reports the "+
				"release and where its assets live. Omitted, the tag is still reported and the block says "+
				"plainly that no forge was asked — never that the tag carries nothing")
	}

	if mode == deriveNotes || mode == deriveReleasePlan {
		fs.StringVar(&na.groups, "groups", "feat=Added,fix=Fixed,perf=Changed,docs=Documentation",
			"comma-separated type=Heading pairs, scoped keys like chore(deps)=Deps win over the bare type;"+
				" a type with no heading writes no entry, and an explicit empty heading (chore(canon)=)"+
				" declares silence for exactly that key while the bare type keeps its heading")
		fs.StringVar(&na.order, "group-order", "Breaking,Added,Changed,Fixed,Documentation",
			"headings in the order they render; rendering never depends on map order")
		fs.StringVar(&na.breaking, "breaking-group", "Breaking",
			"heading breaking changes are lifted into; empty leaves them in their type's group")
		fs.StringVar(&na.compareURL, "compare-url", "",
			"URL prefix a <previous>...<version> range appends to; empty renders plain text")
		fs.StringVar(&na.releaseURL, "release-url", "",
			"URL prefix a lone tag appends to, used for a first release")
		fs.StringVar(&na.pullURL, "pull-url", "", "URL prefix a pull request number appends to")
		fs.StringVar(&na.date, "date", "",
			"release date; defaults to the committer date of --ref, never a wall clock")
		fs.StringVar(&na.changelog, "changelog", "",
			"changelog to splice the section into, above its newest section; empty prints instead")
	}

	if mode == deriveReleasePlan {
		registerPlanFlags(fs, plan)
	}

	if mode == deriveBump {
		fs.BoolVar(&bump.check, "check", false,
			"assert every mirror carries the version last released, rewriting nothing; "+
				"the drift gate a CI run holds between releases. Mirrors carrying exactly "+
				"the version this range derives are the release being cut (check=pending), "+
				"not drift")
		fs.StringVar(&bump.date, "date", "",
			"release date for CITATION.cff's date-released; defaults to the committer date of --ref, never a wall clock")
		fs.StringVar(&bump.expect, "expect", "",
			"with --check: hold the mirrors against this stated version instead of the last release; history "+
				"is not read, so --git-dir need only be the tree")
		fs.StringVar(&bump.manifestDir, "manifest-dir", "",
			"with --check: judge the Cargo package at this directory (relative to --git-dir), its version "+
				"resolved by Cargo's inheritance rule; the root's mirrors are still held to agree")
	}

	if err := fs.Parse(args); err != nil {
		return da, na, bump, plan, exitUsage
	}

	if da.gitDir == "" {
		if _, err := fmt.Fprintf(stderr, "stele derive %s: --git-dir is required\n", mode); err != nil {
			return da, na, bump, plan, exitIO
		}

		return da, na, bump, plan, exitUsage
	}

	if msg := bump.refusal(); msg != "" {
		if _, err := fmt.Fprintf(stderr, "stele derive %s: %s\n", mode, msg); err != nil {
			return da, na, bump, plan, exitIO
		}

		return da, na, bump, plan, exitUsage
	}

	if da.repo != "" && !strings.Contains(da.repo, "/") {
		if _, err := fmt.Fprintf(stderr, "stele derive %s: --repo must be owner/name\n", mode); err != nil {
			return da, na, bump, plan, exitIO
		}

		return da, na, bump, plan, exitUsage
	}

	return da, na, bump, plan, exitOK
}

// runDerive dispatches the mode onto the shared derivation.
func runDerive(mode string, da *deriveArgs, na *notesArgs, bump *bumpArgs, out *latch) error {
	switch mode {
	case deriveNotes:
		return runDeriveNotes(da, na, out)
	case deriveBump:
		return runDeriveBump(da, bump, out)
	default:
		return runDeriveVersion(da, out)
	}
}

// splitTypes reads a comma-separated type list, dropping the empty
// string a bare "" or a trailing comma would otherwise contribute.
func splitTypes(s string) []string {
	var out []string

	for part := range strings.SplitSeq(s, ",") {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}

	return out
}

// deriveRelease is the whole derivation: find the namespace's latest
// release, read the commits since it, and decide what they call for.
func deriveRelease(da *deriveArgs, out *latch) (*derived, error) {
	rules, err := derive.NewRules(splitTypes(da.minor), splitTypes(da.silent), da.zeroX)
	if err != nil {
		return nil, err
	}

	history, err := openDeriveGit(da.gitDir)
	if err != nil {
		return nil, err
	}

	tags, err := history.Tags(context.TODO(), da.ref)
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

	commits, unconventional, err := readRange(history, from, da.ref, splitTypes(da.paths))
	if err != nil {
		return nil, err
	}

	// Counted and reported rather than silently dropped. A break stated
	// only in prose is invisible to every implementation of this format,
	// so the honest thing is to say how much prose was in the range.
	if unconventional > 0 {
		out.logf("%d commit(s) in the range are not conventional and cast no vote", unconventional)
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

	decision, err := rules.Decide(start, commits)
	if err != nil {
		return nil, err
	}

	out.logf("base %s, %d commit(s) in range", start, len(commits))

	if da.releaseAs != "" {
		if decision, err = declare(da, history, decision, out); err != nil {
			return nil, err
		}
	}

	return &derived{history: history, base: base, decision: decision, commits: commits, ref: da.ref}, nil
}

// declare judges the caller's declared version against the derivation.
// The names already taken come from every tag in the repository, not
// from the ones this ref descends from: reachability is the right
// question for measuring a range and the wrong one for minting a name
// (gitrepo.AllTags).
func declare(da *deriveArgs, history deriveHistory, decision derive.Decision, out *latch) (derive.Decision, error) {
	version, err := semver.StrictNewVersion(da.releaseAs)
	if err != nil {
		return derive.Decision{}, fmt.Errorf("derive: --release-as %q: %w", da.releaseAs, err)
	}

	all, err := history.AllTags(context.TODO())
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
func runDeriveVersion(da *deriveArgs, out *latch) error {
	d, err := deriveRelease(da, out)
	if err != nil {
		return err
	}

	previous, err := resolvePrevious(da, d.base, out)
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
func resolvePrevious(da *deriveArgs, base derive.Base, out *latch) (*derive.Previous, error) {
	previous := derive.PreviousOf(base)

	if !previous.Exists || da.repo == "" {
		return &previous, nil
	}

	owner, name, _ := strings.Cut(da.repo, "/")

	release, found, err := newReleaseClient().ReleaseByTag(context.TODO(), owner, name, previous.Tag)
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

// readRange lists the commits a release would cover and parses each
// message, counting the ones that say nothing about versioning.
func readRange(history deriveHistory, from, to string, paths []string) ([]convcommit.Commit, int, error) {
	revs, err := history.Commits(context.TODO(), from, to, paths...)
	if err != nil {
		return nil, 0, err
	}

	commits := make([]convcommit.Commit, 0, len(revs))
	unconventional := 0

	for _, rev := range revs {
		message, msgErr := history.Message(context.TODO(), rev)
		if msgErr != nil {
			return nil, 0, msgErr
		}

		commit, parseErr := convcommit.Parse(message)
		if parseErr != nil {
			if errors.Is(parseErr, convcommit.ErrNotConventional) {
				unconventional++

				continue
			}

			return nil, 0, parseErr
		}

		commits = append(commits, commit)
	}

	return commits, unconventional, nil
}

// reportVersion renders the decision.
//
// The previous block is reported FIRST and unconditionally, before
// the branch on whether anything releases. It describes the
// derivation's input, not its outcome: which release this range was
// measured from is the same fact whether or not the range calls for a
// new one, and a consumer that had to run a release to learn it would
// be back to guessing.
func reportVersion(prefix string, d *derived, previous *derive.Previous, out *latch) error {
	if err := reportPrevious(previous, out); err != nil {
		return err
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

// reportPrevious renders the previous block as one line of JSON, the
// shape `derive facts` established for a value a caller decodes
// rather than reads.
//
// One encoded object rather than a spray of flat keys, because the
// distinctions it carries are structural: a first release has no
// version and no tag, and flat keys can only spell that as empty
// strings — the very thing a consumer would then have to interpret.
func reportPrevious(previous *derive.Previous, out *latch) error {
	encoded, err := jsonx.Marshal(previous)
	if err != nil {
		return fmt.Errorf("derive version: %w", err)
	}

	out.logf("previous=%s", encoded)

	return nil
}

// runDeriveMode runs one mode that writes its own document, mapping
// the two failure kinds onto their exit codes: a broken stream is
// exitIO, a refusal is exitRefused. Shared so a new mode cannot
// invent a third mapping.
//
// It also decides who owns stdout. When the document is going there
// (no --out), progress moves to stderr: a caller piping the payload
// into a job output must receive the payload and nothing else, and a
// progress line in the middle of a JSON document is a corruption that
// only shows up in production. When the document has a file of its
// own, progress keeps stdout.
func runDeriveMode(docPath string, stdout, stderr io.Writer, run func(io.Writer, *latch) error) int {
	logTo := stdout
	if docPath == "" {
		logTo = stderr
	}

	out := &latch{w: logTo}

	return finishDerive(run(stdout, out), out, stderr)
}
