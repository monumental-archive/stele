// The assert verb: read evidence, read a declaration, report
// divergence. Exit codes split three ways because the report's
// verdicts do (docs/report-schema.md): 0 PASS, 1 FAIL, and 4 for
// CANNOT_JUDGE — a run that could not look must never exit like one
// that looked and found drift, or like one that found none.
//
// image-facts keeps the environment contract its bash predecessor
// declared (IMAGE, DIGEST, FACTS): the canon passes values via env:,
// never ${{ }} interpolated into shell, and the callers already
// speak it.

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cargodeny"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/govulncheck"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/population"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
	"github.com/monumental-archive/stele/internal/vexjoin"
)

// exitBlind is CANNOT_JUDGE's own exit code: the run could not see
// enough to judge. Distinct from FAIL (1), usage (2) and stream
// failure (3).
const exitBlind = 4

// The evidence walk's depths.
const (
	depthPresence = "presence"
	depthFull     = "full"
)

// The assert targets.
const (
	targetImageFacts  = "image-facts"
	targetEvidence    = "evidence"
	targetBlastRadius = "blast-radius"
	targetTags        = "tags"
	targetChains      = "chains"
	targetPlans       = "plans"
	targetPermissions = "permissions"
	targetAdvisories  = "advisories"
	targetInventory   = "inventory"

	targetSignerCertificates = "signer-certificates"
)

// openGitSession builds the session a walk reads git objects through
// (stele#384): every repository fetched once, from the same forge
// server the forge reads go to and with the same credential.
func openGitSession(want gitfetch.Want, log func(string, ...any)) *gitfetch.Session {
	return &gitfetch.Session{
		Remote: gitfetch.GitHubRemote(gh.DefaultServer), Token: forgeToken(), Want: want, Log: log,
	}
}

// forgeToken is the credential every forge read and git fetch carries,
// "" for anonymous reads of public repositories.
func forgeToken() string {
	if token := os.Getenv("GITHUB_TOKEN"); token != "" {
		return token
	}

	return os.Getenv("GH_TOKEN")
}

// closeSession removes what a walk fetched. A directory that will not
// go is said, never swallowed: the property is that nothing is left
// behind.
func closeSession(s io.Closer, stderr io.Writer) {
	if err := s.Close(); err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\n", err) //nolint:errcheck // a warning: the run's own verdict stands
	}
}

// assertCommand declares `stele assert <target>`.
func assertCommand() *command {
	return &command{
		name: verbAssert, noun: "target", about: `compare published evidence to a declaration;
exit 0 pass, 1 fail, 4 could-not-judge. Every
target reads the policy's debtFile — written-
down defects are reported, not failed — and
--debt points one run at another file:`,
		subs: []*command{
			{name: targetImageFacts, run: assertImageFacts, about: `a published image's index annotations and every
per-arch config's labels equal the resolved facts
map (env contract: IMAGE, DIGEST, FACTS)`},
			{name: targetEvidence, run: assertEvidence, about: `nothing ships unattested: every release's declared
evidence contract is met and every covered subject
carries a store-resident verdict (--org|--repo
--policy [--debt --snapshot|--capture]; the
snapshot flags replay presence depth only)`},
			{name: targetBlastRadius, run: assertBlastRadius, about: `every SBOM scanned, every advisory finding joined
against the committed VEX decisions by exact
(advisory, package, version) triple (--org|--repo
--policy --vex [--debt --snapshot|--capture])`},
			{name: targetTags, run: assertTags, about: `every release tag: minted by the declared role,
signed from the repository's epoch on (verified
natively, no gitsign binary), target carries a
source chain link — over the history it fetches with
git (--org|--repo --policy [--debt])`},
			{name: targetChains, run: assertChains, about: `every repository in the population: a founded source
chain verifies end to end over every protected
branch, or the repository is a declared exception —
over the history it fetches with git, no checkout and
no source (--org|--repo --policy [--debt])`},
			{name: targetPlans, run: assertPlans, about: `pre-publish: the build legs' inventory plans against
the planned obligations the post-publish walk reads,
and the judged plan set emitted for the derivation
leg to iterate (--policy --classes --machinery-version
[--debt --out] <plan files...>)`},
			{name: targetPermissions, run: assertPermissions, about: `the caller/callee join: every caller's permissions:
grant covers what the reusable tree it calls
requires — one checkout's callers at a pin bump, or
the whole population on a schedule (--policy [--debt
--tree --callers | --org|--repo] [--snapshot|--capture])`},
			{name: targetAdvisories, run: assertAdvisories, about: `one scan joined against the committed VEX
decisions — a Go module's govulncheck stream, or a
Cargo lock's cargo-deny advisories check (--scanner
govulncheck|cargo-deny, default govulncheck): only a
reachable (called) Go advisory or an error-severity
cargo-deny diagnostic gates, and only a decision
DENYING that the advisory applies excuses it — one
that admits, withholds or claims a fix is reported on
the finding (--scan --vex --subject [--scanner
--json])`},
			{name: targetInventory, run: assertInventory, about: `each handed inventory document (an image
scanner's SPDX, for one) carries PURLs and every one
versioned; one that will not read or parse is
CANNOT_JUDGE ([--json] <document>...)`},
			{name: targetSignerCertificates, run: assertSignerCertificates, about: `every certificate a transparency log holds
for a declared signing workflow reconciles against
a signing the population performed; read in chunks
from a checkpoint the caller keeps, each done chunk
written back, the rest reported outstanding
(--policy --checkpoint --org|--repo [--start-at
--budget --debt --json])`},
			{name: targetPublished, run: assertPublished, about: `a release's declared subjects against the stores
that serve them: every file pulled back and compared
to its built digest (a 404 waited on for ten
minutes, any other failure tried three times), every
image tag resolved to its attested index; the
policy's published section says which registry
serves which file (--policy --repo [--subjects
--images --release-tag --package --mode --rehearsal
--out --debt --json])`},
		},
	}
}

// storeAttestor proves store-resident attestations through the same
// trust boundary the verify verb uses — the single-binary payoff: the
// walk asserting "this verifies" and the verifier deciding what
// verifying MEANS are one implementation.
type storeAttestor struct {
	forge  gh.Forge
	bv     verify.BundleVerifier
	issuer string
}

// Verify implements assert.Attestor. A bundle counts only if it
// verifies under the identity AND was signed from an expected pin
// (when pins are given) AND carries the required predicate type.
func (a storeAttestor) Verify(
	ctx context.Context, owner, repo, subjectDigest string, candidates []assert.Candidate, predicateType string,
) error {
	hex := strings.TrimPrefix(subjectDigest, "sha256:")

	bundles, err := a.forge.Attestations(ctx, owner, repo, hex)
	if err != nil {
		return fmt.Errorf("store read: %w", err)
	}

	if len(bundles) == 0 {
		return errNoAttestation
	}

	var last error

	for _, raw := range bundles {
		for i := range candidates {
			c := &candidates[i]

			verified, verr := a.prove(raw, c, hex)
			if verr != nil {
				last = verr

				continue
			}

			if perr := predicateMatches(verified.Payload, predicateType); perr != nil {
				last = perr

				continue
			}

			// The commit-level binding, independent of how the SAN
			// spells the ref: the signing tree must BE the pinned one.
			if c.SignerPin != "" && verified.Extensions.BuildSignerDigest != c.SignerPin {
				last = fmt.Errorf("signed at %q, not the declared pin %q",
					verified.Extensions.BuildSignerDigest, c.SignerPin)

				continue
			}

			return nil
		}
	}

	if last == nil {
		last = errNoAttestation
	}

	return last
}

// prove verifies one bundle under one candidate: an exact identity
// through the BundleVerifier, a published artifact's workflow identity
// through the separate WorkflowVerifier — completed here with the
// attestor's own issuer, exactly as an exact identity is.
func (a storeAttestor) prove(raw jsonx.Raw, c *assert.Candidate, hex string) (*trust.Verified, error) {
	if c.Workflow == nil {
		return a.bv.Attestation(raw, trust.Identity{SAN: c.Identity, Issuer: a.issuer}, hex)
	}

	wv, ok := a.bv.(verify.WorkflowVerifier)
	if !ok {
		return nil, errNoWorkflowVerifier
	}

	w := c.Workflow

	id, err := trust.NewWorkflowIdentity(w.Workflow, a.issuer, w.Owner, w.Ref, w.Runner)
	if err != nil {
		return nil, err
	}

	return wv.AttestationFromWorkflow(raw, &id, hex)
}

// errNoWorkflowVerifier refuses a published artifact's candidate when
// the cryptographic boundary cannot prove one: refused, never passed.
var errNoWorkflowVerifier = errors.New("this verifier cannot prove an artifact another run signed")

// errNoAttestation names an empty store, so a caller can tell it from
// a bundle that was present and refused.
var errNoAttestation = errors.New("the store holds no attestation for this subject")

// predicateMatches checks a verified payload's predicate type when
// one is required. Empty means any predicate is acceptable.
func predicateMatches(payload []byte, predicateType string) error {
	if predicateType == "" {
		return nil
	}

	stmt, err := jsonx.DecodeForeign[struct {
		PredicateType *string `json:"predicateType"`
	}](payload)
	if err != nil {
		return fmt.Errorf("verified payload is not a statement: %w", err)
	}

	if stmt.PredicateType == nil || *stmt.PredicateType != predicateType {
		return fmt.Errorf("predicate type is not %s", predicateType)
	}

	return nil
}

// assertName is a target's command name, which its refusals say.
func assertName(target string) string { return "stele " + verbAssert + " " + target }

// assertRun is one target's run once it knows what it judges: where it
// says what it does, and the one way it ends.
type assertRun struct {
	e               *env
	target, subject string
	jsonOut         bool
	out             *latch
	// forge is what a walk reads its repositories through; nil until
	// readThrough opens it.
	forge gh.Forge
	// recording is the directory forge replays or records, for close to
	// close; nil when the walk is live.
	recording io.Closer
}

// newAssertRun starts a target's run over subject.
func newAssertRun(e *env, target, subject string, jsonOut bool) *assertRun {
	return &assertRun{e: e, target: target, subject: subject, jsonOut: jsonOut, out: e.progress(jsonOut)}
}

// finish ends a run with what its engine answered: the report, or the
// error that stopped it before it could judge its subjects. unread is
// the population such a run is reported over.
func (r *assertRun) finish(ctx context.Context, rep *report.Report, err error, unread report.Population) error {
	if r.out.err != nil {
		return asOutput(r.out.err)
	}

	if err != nil {
		return r.refuse(ctx, err, unread)
	}

	return r.e.emitReport(ctx, rep, r.jsonOut)
}

// refuse ends a run that could not judge: it emits the report the run
// still owes and returns why, beside the report's own verdict.
func (r *assertRun) refuse(ctx context.Context, cause error, unread report.Population) error {
	return errors.Join(cause, r.e.emitReport(ctx, refusal(r.target, r.subject, cause.Error(), unread), r.jsonOut))
}

// refuseToStart ends a walk that never learned its own population. A
// run that cannot name its subjects has not judged them, so the
// population is empty and the verdict is CANNOT_JUDGE — never a pass
// over a set nobody enumerated.
func (r *assertRun) refuseToStart(ctx context.Context, cause error) error {
	return r.refuse(ctx, cause, report.PopulationFromListing(0, "the population could not be enumerated"))
}

// walkIncomplete is the population of a walk that could not finish.
func walkIncomplete() report.Population { return report.PopulationFromListing(0, "walk incomplete") }

// checkScope refuses a walk that does not name exactly one population.
func checkScope(s population.Scope) error {
	switch {
	case s.Org == "" && s.Repo == "":
		return errors.New("--org or --repo is required")
	case s.Org != "" && s.Repo != "":
		return errors.New("--org and --repo are exclusive: one population, named once")
	case s.Repo != "" && !strings.Contains(s.Repo, "/"):
		return errors.New("--repo must be owner/name")
	}

	return nil
}

// recordFlags is --snapshot and --capture: a forge walk replayed from a
// recording, or recorded while it runs live.
type recordFlags struct {
	snapshotDir, captureDir string
}

// register declares the two flags on one target's flag set.
func (r *recordFlags) register(flags *flag.FlagSet) {
	flags.StringVar(&r.snapshotDir, "snapshot", "", "replay a captured snapshot directory instead of the live API")
	flags.StringVar(&r.captureDir, "capture", "", "record every live answer into this directory while walking")
}

// check refuses a run asked to do both.
func (r *recordFlags) check() error {
	if r.snapshotDir != "" && r.captureDir != "" {
		return errors.New("--snapshot and --capture are exclusive: replay reads, capture writes")
	}

	return nil
}

// readThrough opens the forge the run reads: live, unless the flags
// name a recording to replay or to write. The run closes what it opened
// with close.
func (r *assertRun) readThrough(recording *recordFlags) error {
	switch {
	case recording.snapshotDir != "":
		s, err := openSnapshot(recording.snapshotDir)
		if err != nil {
			return err
		}

		r.forge, r.recording = s, s
	case recording.captureDir != "":
		c, err := openCapture(r.e.newForge(), recording.captureDir)
		if err != nil {
			return err
		}

		r.forge, r.recording = c, c
	default:
		r.forge = r.e.newForge()
	}

	return nil
}

// close closes the recording the run read through, if it read one.
func (r *assertRun) close() {
	if r.recording != nil {
		closeSession(r.recording, r.e.stderr)
	}
}

// openSnapshot opens the recording --snapshot names.
func openSnapshot(dir string) (gh.Snapshot, error) {
	s, err := gh.OpenSnapshot(dir)
	if err != nil {
		return gh.Snapshot{}, fmt.Errorf("--snapshot: %w", err)
	}

	return s, nil
}

// openCapture opens the recording of live --capture names.
func openCapture(live gh.Forge, dir string) (gh.Capture, error) {
	c, err := gh.OpenCapture(live, dir)
	if err != nil {
		return gh.Capture{}, fmt.Errorf("--capture: %w", err)
	}

	return c, nil
}

// evidenceArgs is everything the evidence target reads.
type evidenceArgs struct {
	scope     population.Scope
	policy    policyFlag
	debtPath  string
	root      rootFlags
	pins      basePins
	depth     string
	recording recordFlags
	jsonOut   bool
}

// parseEvidenceArgs parses the evidence target's flags.
func parseEvidenceArgs(e *env, args []string) (*evidenceArgs, error) {
	in := &evidenceArgs{}

	flags := flag.NewFlagSet(assertName(targetEvidence), flag.ContinueOnError)
	flags.StringVar(&in.scope.Org, "org", "", "organisation whose releases are walked (this or --repo)")
	flags.StringVar(&in.scope.Repo, "repo", "",
		"owner/name whose releases are walked — the single-repository population (this or --org)")
	in.policy.register(flags, " (required)")
	debtFlag(flags, &in.debtPath)
	in.root.register(flags)
	flags.Var(&in.pins, "base-pins",
		"override one pin-file scope's committed file: <scope>=<path>, repeatable"+
			" (each scope defaults to its own baseImages.scopes[].pinFile)")
	flags.StringVar(&in.depth, "depth", depthPresence,
		"presence (default) or full — full re-verifies every covered release through the verify engine (#4)")
	in.recording.register(flags)
	flags.BoolVar(&in.jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := e.parse(flags, args); err != nil {
		return nil, err
	}

	if err := in.check(); err != nil {
		return nil, usageOf(flags.Name(), err)
	}

	return in, nil
}

// check holds the flags together before anything is opened.
func (in *evidenceArgs) check() error {
	if err := checkScope(in.scope); err != nil {
		return err
	}

	if in.policy.path == "" {
		return errors.New("--policy is required")
	}

	if err := in.recording.check(); err != nil {
		return err
	}

	return in.checkDepth()
}

// checkDepth refuses a depth request the run cannot honour. Full depth
// resolves each release's pins through git (stele#384), while a forge
// snapshot holds no git objects: a replay would fetch them live, and a
// capture would claim a run it did not record — so both refuse, naming
// what to run instead.
func (in *evidenceArgs) checkDepth() error {
	switch {
	case in.depth == depthPresence:
		return nil
	case in.depth != depthFull:
		return fmt.Errorf("--depth %q is not a depth (presence, full)", in.depth)
	case in.recording.snapshotDir != "":
		return errors.New("--snapshot cannot replay --depth full: the release pins are read through git, and a" +
			" snapshot holds no git objects — run --depth full against the live forge, or replay at presence depth")
	case in.recording.captureDir != "":
		return errors.New("--capture cannot record --depth full: the release pins are read through git, and a" +
			" capture records no git objects — capture at presence depth, or run --depth full without --capture")
	default:
		return nil
	}
}

// assertEvidence runs the evidence-completeness walk: policy loaded,
// the forge chosen (live, snapshot replay, or capture-through), the
// contract sources stacked manifest-first, the debt file parsed into
// declared exceptions.
func assertEvidence(ctx context.Context, e *env, args []string) error {
	in, err := parseEvidenceArgs(e, args)
	if err != nil {
		return err
	}

	name := assertName(targetEvidence)

	doc, err := in.policy.load()
	if err != nil {
		return usageOf(name, err)
	}

	pol := doc.Assert()

	ev, err := pol.EvidenceSection()
	if err != nil {
		return usageOf(name, err)
	}

	j, err := openJournal(debtPathFor(pol, in.debtPath), targetEvidence)
	if err != nil {
		return err
	}

	run := newAssertRun(e, targetEvidence, in.scope.Subject(), in.jsonOut)
	defer run.close()

	if err = run.readThrough(&in.recording); err != nil {
		return run.refuseToStart(ctx, err)
	}

	// One run, one root of trust: both halves that verify are handed
	// the same document, resolved once. Re-resolving per half could
	// hand two halves of one verdict two different trust anchors.
	var rootJSON []byte

	if in.depth == depthFull || storeHalvesDeclared(pol) {
		if rootJSON, err = in.root.resolve(ctx, e.resolveTrustedRoot); err != nil {
			return usageOf(name, err)
		}
	}

	store, err := loadStoreInputs(e, pol, run.forge, rootJSON, in.pins)
	if err != nil {
		return usageOf(name, err)
	}

	// The full-depth leg (#4): the walk hands every covered release to
	// the verify engine, so it needs the trust identities and the
	// cryptographic boundary.
	var full *assert.FullDepth

	if in.depth == depthFull {
		var closeAll func(io.Writer)

		owesSource := ev.SourceVerdictFromVersion != nil

		full, closeAll, err = openFullDepth(ctx, e, doc.Verify(), rootJSON, owesSource, run.out.logf)
		if err != nil {
			return usageOf(name, err)
		}
		defer closeAll(e.stderr)
	}

	pop, err := resolvePopulation(ctx, in.scope, run.forge, pol.Population)
	if err != nil {
		return run.refuseToStart(ctx, err)
	}

	rep, err := assert.Evidence(
		ctx, pol, pop, run.forge, contractSources(ev), store.attestor, j, store.pinFiles, full, run.out.logf,
		in.root.facts()...,
	)

	return run.finish(ctx, rep, err, walkIncomplete())
}

// plansArgs is everything the plans target reads.
type plansArgs struct {
	policy    policyFlag
	classes   string
	machinery string
	debtPath  string
	setPath   string
	jsonOut   bool
	planPaths []string
}

// parsePlansArgs parses the plans target's flags.
func parsePlansArgs(e *env, args []string) (*plansArgs, error) {
	in := &plansArgs{}

	flags := flag.NewFlagSet(assertName(targetPlans), flag.ContinueOnError)
	in.policy.register(flags, " (required)")
	flags.StringVar(&in.classes, "classes", "",
		"comma-separated evidence classes this release declares (required)")
	debtFlag(flags, &in.debtPath)
	flags.StringVar(&in.machinery, "machinery-version", "",
		"machinery version the release rides — the owedFrom epochs are judged against it (required)")
	flags.StringVar(&in.setPath, "out", "",
		"write the judged plan set here for the derivation leg to iterate; written only on PASS")
	flags.BoolVar(&in.jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := e.parse(flags, args); err != nil {
		return nil, err
	}

	switch {
	case in.policy.path == "":
		return nil, usageOf(flags.Name(), errors.New("--policy is required"))
	case strings.Trim(in.classes, ",") == "":
		return nil, usageOf(flags.Name(), errors.New("--classes is required — a judgment over no classes judges nothing"))
	case in.machinery == "":
		return nil, usageOf(flags.Name(), errors.New("--machinery-version is required — the owedFrom epochs need it"))
	}

	in.planPaths = flags.Args()

	return in, nil
}

// assertPlans runs the pre-publish plans judgment (.github#544's
// structural half): the build legs' inventory plans against the
// policy's planned obligations, judged BEFORE anything ships —
// through the same policy and the same owedFrom semantics the
// post-publish evidence walk reads, so the two legs cannot disagree
// about what a release owes.
func assertPlans(ctx context.Context, e *env, args []string) error {
	in, err := parsePlansArgs(e, args)
	if err != nil {
		return err
	}

	name := assertName(targetPlans)

	doc, err := in.policy.load()
	if err != nil {
		return usageOf(name, err)
	}

	pol := doc.Assert()

	if _, err = pol.EvidenceSection(); err != nil {
		return usageOf(name, err)
	}

	// The plan paths are operator-supplied; a path that will not read
	// is a broken invocation, not a defective build leg, so it refuses
	// as usage rather than judging blind.
	files := make([]assert.PlanFile, 0, len(in.planPaths))

	for _, path := range in.planPaths {
		content, rerr := os.ReadFile(path) //nolint:gosec // G304: the operator named this file
		if rerr != nil {
			return usageOf(name, fmt.Errorf("reading a build leg's plan: %w", rerr))
		}

		files = append(files, assert.PlanFile{Name: path, Content: content})
	}

	j, err := openJournal(debtPathFor(pol, in.debtPath), targetPlans)
	if err != nil {
		return err
	}

	out := e.progress(in.jsonOut)

	rep := assert.Plans(pol, strings.Split(in.classes, ","), in.machinery, files, j, out.logf)

	if in.setPath != "" {
		if err := emitJudgedSet(in.setPath, rep, out); err != nil {
			return err
		}
	}

	if out.err != nil {
		return asOutput(out.err)
	}

	return e.emitReport(ctx, rep, in.jsonOut)
}

// openJournal opens the run's judgment journal, carrying the
// committed debt file's declared exceptions. EVERY target opens one
// through here (#147): the file holds the org's written-down defects,
// and which walk finds a defect has nothing to do with whether the
// org may write it down.
//
// An absent file is no debt — a run owes nothing to a file nobody
// wrote, and a policy declaring no debtFile has declared no
// exceptions at all; a malformed one is a usage refusal, because a
// reviewed file that parses as nothing would excuse nothing silently.
func openJournal(path, target string) (*report.Journal, error) {
	if path == "" {
		return report.NewJournal(), nil
	}

	content, err := os.ReadFile(path) //nolint:gosec // G304: the operator named this file
	if errors.Is(err, fs.ErrNotExist) {
		return report.NewJournal(), nil
	}

	if err != nil {
		return nil, usageOf(assertName(target),
			fmt.Errorf("reading the debt file (--debt, or the policy's debtFile): %w", err))
	}

	debts, err := report.ParseDebt(content, path)
	if err != nil {
		return nil, usageOf(assertName(target), err)
	}

	return report.NewJournal(debts...), nil
}

// debtFlag declares the override every target carries: the policy
// names the file, and a caller may point one run somewhere else.
func debtFlag(flags *flag.FlagSet, path *string) {
	flags.StringVar(path, "debt", "",
		"path to the committed debt file (defaults to the policy's debtFile)")
}

// debtPathFor resolves which file this run's exceptions come from:
// the caller's override, else the policy's declaration, else none —
// an org that declared no debtFile has declared no exceptions.
func debtPathFor(pol *assert.Policy, override string) string {
	if override != "" {
		return override
	}

	if pol.DebtFile == nil {
		return ""
	}

	return *pol.DebtFile
}

// resolvePopulation enumerates a walk's population once, through the
// one component allowed to enumerate one (stele#153). The forge is
// asked for its listing here and nowhere else: a forge that
// cannot list an organisation can still serve a single-repository
// scope, and saying so by name beats a walk that quietly covers
// nothing.
func resolvePopulation(
	ctx context.Context, scope population.Scope, forge gh.Forge, d *population.Declaration,
) (*population.Set, error) {
	lister, ok := forge.(gh.RepoLister)
	if !ok {
		// Not an error here: a single-repository scope needs no
		// listing at all, and the population says so by name when one
		// is actually required.
		return scope.Resolve(ctx, nil, d)
	}

	return scope.Resolve(ctx, lister, d)
}

// refusal seals the report a walk that could not finish still owes.
// The refusal is itself a finding, recorded through the same door
// every other finding passes through — and over an empty population,
// so it seals CANNOT_JUDGE rather than FAIL: infrastructure that
// refused says nothing about the subject.
func refusal(target, subject, detail string, pop report.Population) *report.Report {
	j := report.NewJournal()
	j.Check(subject, target).Diverged(detail)

	return report.Seal("assert "+target, subject, pop, j, report.NoCanary(), report.NoJudgedSet())
}

// assertInventory runs the inventory target (stele#396): each handed
// document judged by the one admissibility rule. A path that will not
// read is NOT a usage refusal here: the document is the subject, and
// a subject the run could not see is blindness, reported as
// CANNOT_JUDGE with the document named.
func assertInventory(ctx context.Context, e *env, args []string) error {
	var jsonOut bool

	flags := flag.NewFlagSet(assertName(targetInventory), flag.ContinueOnError)
	flags.BoolVar(&jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := e.parse(flags, args); err != nil {
		return err
	}

	if flags.NArg() == 0 {
		return usageOf(flags.Name(), errors.New(
			"at least one inventory document is required — a judgment over none judges nothing",
		))
	}

	files := make([]assert.InventoryFile, 0, flags.NArg())

	for _, path := range flags.Args() {
		content, err := os.ReadFile(path) //nolint:gosec // G304: the operator named this file
		files = append(files, assert.InventoryFile{Name: path, Content: content, ReadErr: err})
	}

	out := e.progress(jsonOut)

	rep := assert.Inventories(files, report.NewJournal(), out.logf)
	if out.err != nil {
		return asOutput(out.err)
	}

	return e.emitReport(ctx, rep, jsonOut)
}

// The scanners the advisories target reads, by the name --scanner
// takes. Absent means govulncheck, so a caller from before the flag
// existed is unchanged (stele#515).
const (
	scannerGovulncheck = "govulncheck"
	scannerCargoDeny   = "cargo-deny"
)

// advisoriesArgs is everything the advisories target reads.
type advisoriesArgs struct {
	scanPath, scanner string
	vexDir            string
	subject           string
	jsonOut           bool
}

// parseAdvisoriesArgs parses the advisories target's flags.
func parseAdvisoriesArgs(e *env, args []string) (*advisoriesArgs, error) {
	in := &advisoriesArgs{}

	flags := flag.NewFlagSet(assertName(targetAdvisories), flag.ContinueOnError)
	flags.StringVar(&in.scanPath, "scan", "", "path to the scanner's JSON output (required)")
	flags.StringVar(&in.scanner, "scanner", scannerGovulncheck,
		"the scanner that wrote --scan: "+scannerGovulncheck+" or "+scannerCargoDeny)
	flags.StringVar(&in.vexDir, "vex", "", "directory of committed *.openvex.json decisions (required)")
	flags.StringVar(&in.subject, "subject", "",
		"what this scan covers, named in the report (required)")
	flags.BoolVar(&in.jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := e.parse(flags, args); err != nil {
		return nil, err
	}

	switch {
	case in.scanPath == "":
		return nil, usageOf(flags.Name(), errors.New("--scan is required"))
	case in.vexDir == "":
		return nil, usageOf(flags.Name(), errors.New("--vex is required"))
	case in.subject == "":
		return nil, usageOf(flags.Name(), errors.New("--subject is required: a report names what it judged"))
	case in.scanner != scannerGovulncheck && in.scanner != scannerCargoDeny:
		return nil, usageOf(flags.Name(),
			fmt.Errorf("--scanner is %s or %s, not %q", scannerGovulncheck, scannerCargoDeny, in.scanner))
	}

	return in, nil
}

// assertAdvisories runs the advisories target: one subject's
// dependency scan, judged against the recorded triage decisions
// through the one join (stele#221). --scanner says which reader the
// scan goes through; the judgment after the reader is one code path
// whichever it is (stele#515).
//
// The scan arrives as a FILE, not on stdin. The producer already
// materialises it — a scan is captured to a temp file precisely so a
// broken scan is not read as a truncated stream — and a path is
// re-readable, nameable in an error, and the shape every other target
// here takes. Divergence from the Python it replaces, recorded rather
// than carried: that read stdin.
func assertAdvisories(ctx context.Context, e *env, args []string) error {
	in, err := parseAdvisoriesArgs(e, args)
	if err != nil {
		return err
	}

	decisions, err := readVEXDir(in.vexDir)
	if err != nil {
		return usageOf(assertName(targetAdvisories), err)
	}

	scan, err := os.ReadFile(in.scanPath)
	if err != nil {
		return usageOf(assertName(targetAdvisories), fmt.Errorf("reading the scan (--scan): %w", err))
	}

	run := newAssertRun(e, targetAdvisories, in.subject, in.jsonOut)

	// A scan that did not happen is CANNOT_JUDGE — never a pass over an
	// empty finding set, which is exactly what a truncated or foreign
	// stream would otherwise render as.
	rep, err := in.judge(scan, decisions, run.out.logf)

	return run.finish(ctx, rep, err, report.PopulationFromEvidence(0, "no readable "+in.scanner+" scan"))
}

// judge reads the scan through the reader of the scanner that wrote it
// and judges what it found; an error is a scan that could not be read.
func (in *advisoriesArgs) judge(
	scan []byte, decisions *vexjoin.Decisions, logf func(string, ...any),
) (*report.Report, error) {
	if in.scanner == scannerCargoDeny {
		found, err := cargodeny.Read(scan)
		if err != nil {
			return nil, err
		}

		return assert.CargoAdvisories(in.subject, found, decisions, report.NewJournal(), logf), nil
	}

	found, err := govulncheck.Read(scan)
	if err != nil {
		return nil, err
	}

	return assert.Advisories(in.subject, found, decisions, report.NewJournal(), logf), nil
}

// assertImageFacts runs the image-facts target: env contract read and
// refused by name (#82 — a missing input fails by its name, never by
// expanding to nothing), the engine judged, the report sealed out.
func assertImageFacts(ctx context.Context, e *env, args []string) error {
	var (
		jsonOut  bool
		debtPath string
	)

	flags := flag.NewFlagSet(assertName(targetImageFacts), flag.ContinueOnError)
	// This target reads no policy — the env contract is its whole
	// input — so the debt file is named here or not at all.
	flags.StringVar(&debtPath, "debt", "", "path to the committed debt file (this target reads no policy)")
	flags.BoolVar(&jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := e.parse(flags, args); err != nil {
		return err
	}

	image, digest, facts := os.Getenv("IMAGE"), os.Getenv("DIGEST"), os.Getenv("FACTS")

	for _, in := range []struct{ name, value string }{{"IMAGE", image}, {"DIGEST", digest}, {"FACTS", facts}} {
		if in.value == "" {
			return usageOf(flags.Name(), fmt.Errorf("%s must be set", in.name))
		}
	}

	j, err := openJournal(debtPath, targetImageFacts)
	if err != nil {
		return err
	}

	run := newAssertRun(e, targetImageFacts, image+"@"+digest, jsonOut)

	rep, err := assert.ImageFacts(ctx, image, digest, []byte(facts), e.newOCIReader(), j, run.out.logf)

	return run.finish(ctx, rep, err, report.PopulationFromEvidence(0, "registry read incomplete"))
}

// emitJudgedSet places the collapsed entry set the judgment judged,
// for the derivation leg to iterate — the same bytes the report
// carries, read back off the seal rather than rendered a second time
// (stele#151).
//
// Only a PASS emits: the set exists to be iterated, and one that
// failed judgment must not be there to iterate. The exit code is one
// guard; a workflow that reads the file regardless must find nothing
// rather than a plan the guard refused.
func emitJudgedSet(path string, rep *report.Report, out *latch) error {
	if !rep.Passed() {
		out.logf("assert: plans: the verdict is %s — the judged set is not emitted", rep.Verdict())

		return nil
	}

	encode := func(w io.Writer) error { return jsonx.Encode(w, rep.Judged()) }
	if err := writeDoc("--out", path, sharedRW, encode); err != nil {
		return asOutput(err)
	}

	return nil
}

// sharedRW is the mode of a document the caller hands on to others: the
// process's umask says who may read it.
const sharedRW = 0o666

// writeDoc places one document at the path flagName was given, created
// with mode when it is not there. A failure names the flag: a tool whose
// job is asserting facts must not report success after failing to write
// what it found, and must say which of its outputs is missing. Every
// document a flag names is written here, so the placement contract is
// stated once; how the command ends over a failure is the caller's to
// say.
func writeDoc(flagName, path string, mode fs.FileMode, encode func(io.Writer) error) error {
	const create = os.O_WRONLY | os.O_CREATE | os.O_TRUNC

	f, err := os.OpenFile(path, create, mode) //nolint:gosec // G304: the operator named this file
	if err != nil {
		return fmt.Errorf("%s: %w", flagName, err)
	}

	if err := encodeInto(f, encode); err != nil {
		return fmt.Errorf("%s: %w", flagName, err)
	}

	return nil
}

// encodeInto encodes one document into a file just created and closes
// it. Both the encode and the close can lose bytes, so they are one
// error.
func encodeInto(f *os.File, encode func(io.Writer) error) error {
	return errors.Join(encode(f), f.Close())
}

// verbatim is the encoder of a document already rendered.
func verbatim(content []byte) func(io.Writer) error {
	return func(w io.Writer) error {
		if _, err := w.Write(content); err != nil {
			return fmt.Errorf("write: %w", err)
		}

		return nil
	}
}

// findingLine renders one finding's substance for the human stream.
func findingLine(f *report.Finding) string {
	if f.Expected != "" || f.Actual != "" {
		return fmt.Sprintf("%s (expected %q, actual %q)", f.Detail, f.Expected, f.Actual)
	}

	return f.Detail
}

// blastRadiusArgs is everything the blast-radius target reads.
type blastRadiusArgs struct {
	scope     population.Scope
	policy    policyFlag
	vexDir    string
	debtPath  string
	recording recordFlags
	jsonOut   bool
}

// parseBlastRadiusArgs parses the blast-radius target's flags.
func parseBlastRadiusArgs(e *env, args []string) (*blastRadiusArgs, error) {
	in := &blastRadiusArgs{}

	flags := flag.NewFlagSet(assertName(targetBlastRadius), flag.ContinueOnError)
	flags.StringVar(&in.scope.Org, "org", "", "organisation whose SBOMs are scanned (this or --repo)")
	flags.StringVar(&in.scope.Repo, "repo", "",
		"owner/name whose SBOMs are scanned — the single-repository population (this or --org)")
	in.policy.register(flags, " (required)")
	flags.StringVar(&in.vexDir, "vex", "", "directory of committed *.openvex.json decisions (required)")
	debtFlag(flags, &in.debtPath)
	in.recording.register(flags)
	flags.BoolVar(&in.jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := e.parse(flags, args); err != nil {
		return nil, err
	}

	if err := in.check(); err != nil {
		return nil, usageOf(flags.Name(), err)
	}

	return in, nil
}

// check holds the flags together before anything is read.
func (in *blastRadiusArgs) check() error {
	if err := checkScope(in.scope); err != nil {
		return err
	}

	switch {
	case in.policy.path == "":
		return errors.New("--policy is required")
	case in.vexDir == "":
		return errors.New("--vex is required")
	}

	return in.recording.check()
}

// assertBlastRadius runs the SBOM scan walk: policy and VEX decisions
// loaded, the forge and scanner resolved, the verdict sealed.
func assertBlastRadius(ctx context.Context, e *env, args []string) error {
	in, err := parseBlastRadiusArgs(e, args)
	if err != nil {
		return err
	}

	doc, err := in.policy.load()
	if err != nil {
		return usageOf(assertName(targetBlastRadius), err)
	}

	pol := doc.Assert()

	decisions, err := readVEXDir(in.vexDir)
	if err != nil {
		return usageOf(assertName(targetBlastRadius), err)
	}

	run := newAssertRun(e, targetBlastRadius, in.scope.Subject(), in.jsonOut)
	defer run.close()

	if err = run.readThrough(&in.recording); err != nil {
		return run.refuseToStart(ctx, err)
	}

	pop, err := resolvePopulation(ctx, in.scope, run.forge, pol.Population)
	if err != nil {
		return run.refuseToStart(ctx, err)
	}

	j, err := openJournal(debtPathFor(pol, in.debtPath), targetBlastRadius)
	if err != nil {
		return err
	}

	rep, err := assert.BlastRadius(ctx, pol, pop, run.forge, e.newScanner(), decisions, j, run.out.logf)

	return run.finish(ctx, rep, err, walkIncomplete())
}

// readVEXDir parses every committed OpenVEX document in the directory.
// An empty or absent directory decides NOTHING (the vexjoin law); a
// malformed statement refuses, because a reviewed decision that parses
// as nothing decides nothing silently. The error names no command:
// each caller refuses in its own name.
func readVEXDir(dir string) (*vexjoin.Decisions, error) {
	decisions := &vexjoin.Decisions{}

	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return decisions, nil
	}

	if err != nil {
		return nil, fmt.Errorf("vex decisions (--vex): %w", err)
	}

	if err := errors.Join(parseVEXDir(root, decisions), root.Close()); err != nil {
		return nil, err
	}

	return decisions, nil
}

// parseVEXDir parses every decision in the directory, opened, into
// decisions.
func parseVEXDir(root *os.Root, decisions *vexjoin.Decisions) error {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return fmt.Errorf("vex decisions (--vex): %w", err)
	}

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".openvex.json") {
			continue
		}

		doc, rerr := root.ReadFile(e.Name())
		if rerr != nil {
			return fmt.Errorf("vex decisions (--vex): %w", rerr)
		}

		if perr := vexjoin.Parse(decisions, doc, e.Name()); perr != nil {
			return perr
		}
	}

	return nil
}

// historyArgs is everything a target that walks fetched history reads:
// the tag audit's surface and the chain audit's.
type historyArgs struct {
	scope    population.Scope
	policy   policyFlag
	debtPath string
	root     rootFlags
	jsonOut  bool
}

// parseHistoryArgs parses such a target's flags. orgIs and repoIs say
// what the target reads of the population each names.
func parseHistoryArgs(e *env, target, orgIs, repoIs string, args []string) (*historyArgs, error) {
	in := &historyArgs{}

	flags := flag.NewFlagSet(assertName(target), flag.ContinueOnError)
	flags.StringVar(&in.scope.Org, "org", "", "organisation "+orgIs+" (this or --repo)")
	flags.StringVar(&in.scope.Repo, "repo", "",
		"owner/name "+repoIs+" — the single-repository population (this or --org)")
	in.policy.register(flags, " (required)")
	debtFlag(flags, &in.debtPath)
	in.root.register(flags)
	flags.BoolVar(&in.jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := e.parse(flags, args); err != nil {
		return nil, err
	}

	if err := checkScope(in.scope); err != nil {
		return nil, usageOf(flags.Name(), err)
	}

	if in.policy.path == "" {
		return nil, usageOf(flags.Name(), errors.New("--policy is required"))
	}

	return in, nil
}

// assertTags runs the tag audit (stele#83): policy loaded, the tag
// verifier bound to the trust boundary, the walk sealed out.
func assertTags(ctx context.Context, e *env, args []string) error {
	in, err := parseHistoryArgs(e, targetTags, "whose tags are audited", "whose tags are audited", args)
	if err != nil {
		return err
	}

	name := assertName(targetTags)

	doc, err := in.policy.load()
	if err != nil {
		return usageOf(name, err)
	}

	pol := doc.Assert()

	if pol.Tags == nil {
		return usageOf(name, errors.New("the policy declares no tags section"))
	}

	// nil where every epoch is pending: nothing is signed yet, so no
	// trusted root is needed and the walk is handed no verifier.
	var tv assert.TagVerifier

	if owesSignatures(pol.Tags) {
		var rootJSON []byte
		if rootJSON, err = in.root.resolve(ctx, e.resolveTrustedRoot); err != nil {
			return usageOf(name, err)
		}

		if tv, err = e.newTagVerifier(rootJSON, *pol.Tags.IdentityPattern, *pol.Issuer); err != nil {
			return usageOf(name, err)
		}
	}

	run := newAssertRun(e, targetTags, in.scope.Subject(), in.jsonOut)

	// A policy with no source section protects no branch, so there is no
	// ledger to read and no link any tag could be witnessed by.
	var source policy.Source
	if doc.Source != nil {
		source = *doc.Source
	}

	// Every branch, every tag and each ledger, commits-only but for the
	// notes: whether a linked commit is reachable at all is answered only
	// from every ref (stele#384, stele#408).
	git := e.newGitSession(gitfetch.Want{Heads: true, NotesRefs: ledgerRefs(&source), Tags: true}, run.out.logf)
	if err = git.Check(ctx); err != nil {
		return usageOf(name, err)
	}
	defer closeSession(git, e.stderr)

	pop, err := resolvePopulation(ctx, in.scope, e.newForge(), pol.Population)
	if err != nil {
		return run.refuseToStart(ctx, err)
	}

	j, err := openJournal(debtPathFor(pol, in.debtPath), targetTags)
	if err != nil {
		return err
	}

	rep, err := assert.Tags(ctx, pol, pop, git, tv, source.ProtectedBranches, j, run.out.logf, in.root.facts()...)

	return run.finish(ctx, rep, err, walkIncomplete())
}

// assertChains runs the chain-coverage audit (stele#94): the last
// evidence-audit bash's walk, over the history it fetches itself
// (stele#384). The policy's chains section carries the declared
// exceptions; its source section carries the protected branches and
// where each one's ledger lives — one declaration, read here rather
// than restated.
func assertChains(ctx context.Context, e *env, args []string) error {
	in, err := parseHistoryArgs(e, targetChains, "whose chains are audited", "whose chain is audited", args)
	if err != nil {
		return err
	}

	name := assertName(targetChains)

	doc, err := in.policy.load()
	if err != nil {
		return usageOf(name, err)
	}

	pol, vpol := doc.Assert(), doc.Verify()

	switch {
	case pol.Chains == nil:
		return usageOf(name, errors.New("the policy declares no chains section"))
	case vpol.Source == nil:
		return usageOf(name, errors.New("the policy declares no source section — the chain audit needs one"))
	}

	rootJSON, err := in.root.resolve(ctx, e.resolveTrustedRoot)
	if err != nil {
		return usageOf(name, err)
	}

	bv, err := e.newBundleVerifier(rootJSON)
	if err != nil {
		return usageOf(name, err)
	}

	run := newAssertRun(e, targetChains, in.scope.Subject(), in.jsonOut)

	// Each protected branch commits-only and its ledger whole, one
	// fetch per repository (stele#384).
	git := e.newGitSession(
		gitfetch.Want{Branches: protectedRefs(vpol.Source), NotesRefs: ledgerRefs(vpol.Source)}, run.out.logf,
	)
	if err = git.Check(ctx); err != nil {
		return usageOf(name, err)
	}
	defer closeSession(git, e.stderr)

	cv := chainWalker{vpol: vpol, git: git, bv: bv, log: run.out.logf}

	pop, err := resolvePopulation(ctx, in.scope, e.newForge(), pol.Population)
	if err != nil {
		return run.refuseToStart(ctx, err)
	}

	j, err := openJournal(debtPathFor(pol, in.debtPath), targetChains)
	if err != nil {
		return err
	}

	rep, err := assert.Chains(
		ctx, pol, pop, git, cv, vpol.Source.ProtectedBranches, j, run.out.logf, in.root.facts()...,
	)

	return run.finish(ctx, rep, err, walkIncomplete())
}

// protectedRefs is one fully qualified ref per protected branch: the
// histories every reader of the source section fetches.
func protectedRefs(src *policy.Source) []string {
	refs := make([]string, 0, len(src.ProtectedBranches))
	for i := range src.ProtectedBranches {
		refs = append(refs, src.ProtectedBranches[i].Ref())
	}

	return refs
}

// ledgerRefs is the notes ref each protected branch keeps its ledger
// in: what every reader of those histories fetches beside them.
func ledgerRefs(src *policy.Source) []string {
	refs := make([]string, 0, len(src.ProtectedBranches))
	for _, b := range src.ProtectedBranches {
		refs = append(refs, *b.NotesRef)
	}

	return refs
}

// chainWalker binds the audit's verification seam to the real chain
// engine over the fetched history — the single-binary payoff again:
// the audit asserting "this chain verifies" and the verifier deciding
// what verifying MEANS are one implementation.
type chainWalker struct {
	vpol *policy.Policy
	git  *gitfetch.Session
	bv   verify.BundleVerifier
	log  verify.Logf
}

// Verify implements assert.ChainVerifier.
func (c chainWalker) Verify(ctx context.Context, owner, repo string, b *policy.ProtectedBranch) (int, error) {
	h, err := c.git.Snapshot(ctx, owner, repo, b.Ref(), *b.NotesRef)
	if err != nil {
		return 0, err
	}

	verdict, err := verify.Chain(c.vpol, verify.Repository{Owner: owner, Name: repo}, b, h, c.bv, c.log)
	if err != nil {
		return 0, err
	}

	return verdict.Links(), nil
}

// owesSignatures reports whether the tag audit has a signature to
// verify: exactly when some epoch is not pending.
func owesSignatures(tags *assert.TagsPolicy) bool {
	for _, epoch := range tags.Epochs {
		if epoch != assert.EpochPending {
			return true
		}
	}

	return false
}

// loadTagTrust builds the gitsign verifier over the trust package. The
// proof floor is NOT bound here: it is a per-tag value the walk
// computes from the policy's declared boundary (stele#186).
func loadTagTrust(rootJSON []byte, sanPattern, issuer string) (tagTrust, error) {
	tr, err := trust.LoadRoot(rootJSON)
	if err != nil {
		return tagTrust{}, fmt.Errorf("trusted root: %w", err)
	}

	v, err := trust.NewVerifier(tr)
	if err != nil {
		return tagTrust{}, fmt.Errorf("verifier: %w", err)
	}

	id, err := tagIdentity(sanPattern, issuer)
	if err != nil {
		return tagTrust{}, err
	}

	return tagTrust{v: v, id: id}, nil
}

// tagTrust adapts trust.VerifyTag to the walk's seam.
type tagTrust struct {
	v  *trust.Verifier
	id trust.TagIdentity
}

func (t tagTrust) Verify(ctx context.Context, payload, signature []byte, floor string) (assert.TagProof, error) {
	verdict, err := t.v.VerifyTag(ctx, payload, signature, t.id, trust.TagFloor(floor))
	if err != nil {
		return assert.TagProof{}, err
	}

	observed := make([]string, 0, len(verdict.Observed))
	for _, o := range verdict.Observed {
		observed = append(observed, o.String())
	}

	return assert.TagProof{
		SAN:      verdict.SAN,
		Depth:    string(verdict.Depth),
		Observed: strings.Join(observed, ", "),
	}, nil
}
