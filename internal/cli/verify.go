// The verify verb: argument surface for the four verification modes
// (release, vsa, chain, level), each a thin assembly of the policy,
// the trust boundary and the engine. Effectful constructors come from
// the run's env, so every guard branch here is reachable from a table
// test; the constructors themselves are proven in their own packages
// and in shadow mode.

package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/evidence"
	"github.com/monumental-archive/stele/internal/ghstore"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/population"
	"github.com/monumental-archive/stele/internal/published"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// exitRefused is verification's own failure: the evidence did not
// prove the claim. Distinct from usage (2) and stream failure (3).
const exitRefused = 1

// The mode names, the dispatch vocabulary.
const (
	modeRelease   = "release"
	modeVSA       = "vsa"
	modeSourceVSA = "source-vsa"
	modeChain     = "chain"
	modeRepro     = "repro"
)

// env's constructors for the commands that are not handed an env yet
// (stele#592), swapped only by tests.
//
//nolint:gochecknoglobals // test seams, written only by test setup
var (
	newBundleVerifier = func(rootJSON []byte) (verify.BundleVerifier, error) { return loadTrustAdapter(rootJSON) }

	newStore = func(noRetry bool) verify.Store { return newStoreClient(noRetry) }
)

// loadTrustAdapter builds the cryptographic verifier from a trusted
// root.
func loadTrustAdapter(rootJSON []byte) (trustAdapter, error) {
	tr, err := trust.LoadRoot(rootJSON)
	if err != nil {
		return trustAdapter{}, fmt.Errorf("trusted root: %w", err)
	}

	v, err := trust.NewVerifier(tr)
	if err != nil {
		return trustAdapter{}, fmt.Errorf("verifier: %w", err)
	}

	return trustAdapter{v: v}, nil
}

// newStoreClient builds the client over the forge's attestation store.
func newStoreClient(noRetry bool) *ghstore.Client {
	c := ghstore.New(forgeToken())
	if noRetry {
		// The auditor stance: a wrong digest refuses now instead of
		// riding the just-published propagation ladder (#19 item 4).
		c.Attempts = 1
	}

	return c
}

// openCloneHistory reads one protected branch's chain history, from its
// tip, out of a local clone.
func openCloneHistory(ctx context.Context, dir string, b *policy.ProtectedBranch) (*chain.History, error) {
	r, err := openWalkRepo(ctx, dir)
	if err != nil {
		return nil, err
	}

	return r.HistoryAt(ctx, b, b.Ref())
}

// trustAdapter implements the engine's BundleVerifier over the trust
// package: bundle parsing plus the org verification stance.
type trustAdapter struct {
	v *trust.Verifier
}

func (a trustAdapter) Attestation(bundleJSON []byte, id trust.Identity, sha256Hex string) (*trust.Verified, error) {
	b, err := trust.LoadBundle(bundleJSON)
	if err != nil {
		return nil, fmt.Errorf("attestation: %w", err)
	}

	v, err := a.v.Verify(b, id, "sha256", sha256Hex)
	if err != nil {
		return nil, fmt.Errorf("attestation: %w", err)
	}

	return v, nil
}

// AttestationFromWorkflow proves a DSSE bundle another run signed,
// under a workflow identity: the path a published base is verified
// on (stele#402), reached only through verify.WorkflowVerifier.
func (a trustAdapter) AttestationFromWorkflow(
	bundleJSON []byte, id *trust.WorkflowIdentity, sha256Hex string,
) (*trust.Verified, error) {
	b, err := trust.LoadBundle(bundleJSON)
	if err != nil {
		return nil, fmt.Errorf("attestation: %w", err)
	}

	v, err := a.v.VerifyFromWorkflow(b, id, "sha256", sha256Hex)
	if err != nil {
		return nil, fmt.Errorf("attestation: %w", err)
	}

	return v, nil
}

// LoggedAt is the transparency log's observed instant of a verified
// signing — trust.Verified's own reading, unrepeated.
func (trustAdapter) LoggedAt(v *trust.Verified) (time.Time, error) { return v.LoggedAt() }

func (a trustAdapter) Blob(bundleJSON []byte, id trust.Identity, sha256Hex string) (*trust.Verified, error) {
	b, err := trust.LoadBundle(bundleJSON)
	if err != nil {
		return nil, fmt.Errorf("blob: %w", err)
	}

	v, err := a.v.VerifyBlob(b, id, "sha256", sha256Hex)
	if err != nil {
		return nil, fmt.Errorf("blob: %w", err)
	}

	return v, nil
}

// MeasureBlob proves a bundle and reports who signed, asserting no
// identity — the measurement path (internal/verify/measure.go), never
// a gate.
func (a trustAdapter) MeasureBlob(bundleJSON []byte, sha256Hex string) (*trust.Verified, error) {
	b, err := trust.LoadBundle(bundleJSON)
	if err != nil {
		return nil, fmt.Errorf("measure: %w", err)
	}

	v, err := a.v.MeasureBlob(b, "sha256", sha256Hex)
	if err != nil {
		return nil, fmt.Errorf("measure: %w", err)
	}

	return v, nil
}

// MeasureAttestation proves a DSSE bundle and returns what it said,
// asserting no identity — the measurement path, never a gate.
func (a trustAdapter) MeasureAttestation(bundleJSON []byte, sha256Hex string) (*trust.Verified, error) {
	b, err := trust.LoadBundle(bundleJSON)
	if err != nil {
		return nil, fmt.Errorf("measure: %w", err)
	}

	v, err := a.v.MeasureAttestation(b, "sha256", sha256Hex)
	if err != nil {
		return nil, fmt.Errorf("measure: %w", err)
	}

	return v, nil
}

func (a trustAdapter) Peek(bundleJSON []byte) ([]byte, error) {
	payload, err := trust.PeekStatement(bundleJSON)
	if err != nil {
		return nil, fmt.Errorf("peek: %w", err)
	}

	return payload, nil
}

// latch adapts a writer into the engine's Logf, remembering the
// first write failure: a verifier must not report success after
// failing to say what it verified.
type latch struct {
	w   io.Writer
	err error
}

func (l *latch) logf(format string, args ...any) {
	if l.err != nil {
		return
	}

	_, l.err = fmt.Fprintf(l.w, format+"\n", args...)
}

// verifyArgs is everything the four modes read, parsed in one place.
type verifyArgs struct {
	policy        policyFlag
	root          rootFlags
	repo          string
	tag           string
	subjects      string
	sboms         string
	inventories   string
	signerPin     string
	machineryPin  string
	gitDir        string
	ref           string
	mode          string
	jsonOut       bool
	noRetry       bool
	p             *policy.Policy
	coords        verify.Coords
	subjectList   []verify.Subject
	sbomList      []verify.Subject
	inventoryList []verify.Subject
	bv            verify.BundleVerifier
	// evidence is the policy's evidence section, nil when it declares
	// none. source-vsa: it names the asset the verdict is published as.
	// release and vsa: it says where a release states what it shipped,
	// read when that is derived.
	evidence    *assert.EvidencePolicy
	sourceAsset string
}

// verifyCommand declares `stele verify <mode>`. Four modes judge
// published evidence cryptographically and share one argument surface;
// the other three share none of it.
func verifyCommand() *command {
	shared := func(mode, about string) *command {
		return &command{name: mode, about: about, run: func(ctx context.Context, e *env, args []string) error {
			return verifyMode(ctx, e, mode, args)
		}}
	}

	return &command{
		name: verbVerify, noun: nounMode, about: `verify published evidence, and the documents
that judge it; modes:`,
		subs: []*command{
			shared(modeRelease, `every attestation of one release against the pinned
signer identity, the four verifying-artifacts
comparisons, subject coverage, the release decision`),
			shared(modeVSA, `the published verdict, as the spec's consumer procedure`),
			shared(modeSourceVSA, `a release tag's source verdict, read from the release
asset the policy names and held against the
tag's commit and that commit's chain link as they stand`),
			shared(modeChain, `the source chain: coverage tip→genesis and the ledger`),
			// Repro is a pure comparison: no policy, no trust material, no
			// store.
			{name: modeRepro, run: verifyRepro, about: `the reproducibility rebuild: the release's checksum
manifest against the rebuild's, over the class and
targets the rebuild declares it covered, one typed
finding per artifact that failed to reproduce; with
--classes, the pre-release form: the first build
against the rebuild, class by class`},
			// The base gate judges against the policy's declared base
			// scopes and upstream entries, and resolves trust material
			// only for a first-party reference.
			{name: modeBase, run: verifyBase, about: `every base a build is about to instantiate, under the
one declaration in the policy that claims it: a
first-party base's provenance at the ref its tag
implies, an official image's published provenance held
to its declared source; a reference nothing claims is
named, and a build with none to judge exits 0`},
			// The load-check is offline and answers about the document
			// itself, so it holds none of the inputs the modes above
			// judge WITH — and writes nothing on success.
			{name: modePolicy, run: loadPolicyDoc, about: `one committed policy document against this engine's own
loader, offline and reaching nothing: exit 0 if it
loads, else the loader's refusal verbatim. The drift
guard for a pinned binary — the engine is asked, never
an epoch re-derived beside it`},
		},
	}
}

// verifyMode runs one of the modes verifyArgs serves.
func verifyMode(ctx context.Context, e *env, mode string, args []string) error {
	va, err := parseVerifyArgs(ctx, e, mode, args)
	if err != nil {
		return err
	}

	out := e.progress(va.jsonOut)

	outcome, err := runVerify(ctx, e, va, out)
	if out.err != nil {
		return asOutput(out.err)
	}

	// An interrupted run has no verdict to seal.
	if cut := interrupted(ctx); cut != nil {
		return cut
	}

	if va.jsonOut {
		if encErr := sealVerifyReport(va, outcome, err).Encode(e.stdout); encErr != nil {
			return asOutput(encErr)
		}
	}

	if err != nil {
		return asRefused(err)
	}

	return nil
}

// reproName is the comparison's command name, which its refusals say.
const reproName = "stele verify repro"

// reproArgs is the comparison's surface: the post-release form's own
// inputs, and the pre-release form's when --classes chose it.
type reproArgs struct {
	repo, tag, released, rebuilt, class, targets string
	policy                                       policyFlag
	jsonOut                                      bool
	// pre is nil in the post-release form.
	pre *preReleaseArgs
}

// verifyRepro runs the reproducibility comparison (stele#96): the
// release's own manifest against the digests an independent rebuild
// produced. The rebuild itself is orchestration and stays with the
// caller; only the judgment lives here, and it speaks the report's
// tri-state — an empty subject population is a population of zero,
// which seals CANNOT_JUDGE, never PASS, because a repro claim over
// nothing is not a proof.
//
// The released manifest is taken WHOLE (stele#156). The flag it
// replaced asked for "the RELEASED artifacts" — a set only this
// engine's private knowledge could draw, so a caller could honour the
// contract only by reimplementing the tool, which is exactly what the
// canon's audit did in thirty lines of workflow bash. Now the engine
// reads which entries are build subjects: from the manifest's own
// typing where it carries one, and from the org's declared vocabulary
// where a legacy or foreign manifest does not.
//
// A rebuild that covers ONE class says so with --class (stele#185).
// Judging the whole release against a single class's rebuild reported
// every other class as absent from it — thirteen artifacts of a
// fourteen-artifact release, and two supply-chain issues filed against
// a release that was fine (release-lab v0.25.3). The scope is
// narrowed only where the released manifest can answer it; where it
// cannot, the population stays the whole release and the verdict says
// which of the two it is.
//
// A rebuild's unit is finer than a class, though: it is a TARGET, and
// --targets is where the caller declares which ones it covered
// (stele#223). The judged population is then that declaration —
// reconciled against the manifest's own typing through
// internal/population, never derived from what the rebuild happened
// to produce, because a population drawn from output passes a rebuild
// that silently produced nothing. A target nobody declared produces
// nothing at all; a declared target this release cannot place is
// CANNOT_JUDGE by name. Measured on release-lab v0.26.0: a healthy
// one-target rebuild of a four-artifact class returned FAIL over the
// three artifacts nobody asked it to rebuild.
func verifyRepro(ctx context.Context, e *env, args []string) error {
	ra, err := parseReproArgs(e, args)
	if err != nil {
		return err
	}

	if ra.pre != nil {
		return runPreReleaseRepro(ctx, e, ra.pre)
	}

	return runRepro(ctx, e, ra)
}

// parseReproArgs parses the flags of both forms and refuses a run that
// states neither whole.
func parseReproArgs(e *env, args []string) (*reproArgs, error) {
	ra := &reproArgs{}

	fs := flag.NewFlagSet(reproName, flag.ContinueOnError)
	fs.StringVar(&ra.repo, "repo", "", "owner/repo whose release is under rebuild (required)")
	fs.StringVar(&ra.tag, "tag", "", "release tag under rebuild (required)")
	fs.StringVar(&ra.released, "released", "",
		"the RELEASED manifest, whole (required) — a typed evidence manifest, whose build-subject "+
			"entries are the population, or a legacy sha256sum manifest classified through --policy")
	fs.StringVar(&ra.rebuilt, "rebuilt", "", "sha256sum manifest of the REBUILT artifacts (required)")
	ra.policy.register(fs, ", whose evidence vocabulary types an UNTYPED released manifest; unused, and not "+
		"read, when the manifest carries its own typing. In the pre-release form (--classes) it is "+
		"required: each class's subject shape is declared in its evidence.classes")
	fs.StringVar(&ra.class, "class", "",
		"the evidence class this rebuild covers — the population narrows to the artifacts the released "+
			"manifest says that class built. Omit when the rebuild covers the whole release. A manifest "+
			"carrying no class answer keeps the whole-release population and reports that it did")
	fs.StringVar(&ra.targets, "targets", "",
		"the build targets this rebuild covered, comma-separated — the declaration the judged population "+
			"IS. The artifacts the released manifest says those targets produced are judged; a target "+
			"nobody declared produces no finding and no count; a declared target this release cannot "+
			"place is CANNOT_JUDGE, named. Omit when the rebuild covered every target of its scope. An "+
			"empty element is refused rather than dropped — a declaration with a hole in it is not one")
	fs.BoolVar(&ra.jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	pa := &preReleaseArgs{}
	fs.StringVar(&pa.classes, "classes", "",
		"the PRE-RELEASE form (stele#401): the classes requested of both builds, comma-separated. Each is"+
			" compared from --first and --rebuild; every requested class must have subjects in both")
	fs.Var(&pa.first, "first",
		"pre-release: one class's output from the FIRST build, as <class>=<path> — a sha256sum manifest, or"+
			" for a registry class the directory of digest files its legs wrote; repeatable once per class")
	fs.Var(&pa.rebuild, "rebuild",
		"pre-release: the same class's output from the REBUILD, in the same shape as --first")
	fs.BoolVar(&pa.rehearsal, "rehearsal", false,
		"pre-release: the run pushed no image, so registry classes are reported as not compared")

	if err := e.parse(fs, args); err != nil {
		return nil, err
	}

	if err := reproForm(fs); err != nil {
		return nil, usageOf(reproName, err)
	}

	if named(fs, "classes") {
		ra.pre = pa
		pa.repo, pa.tag, pa.jsonOut, pa.policy = ra.repo, ra.tag, ra.jsonOut, ra.policy

		if err := pa.check(); err != nil {
			return nil, usageOf(reproName, err)
		}

		return ra, nil
	}

	if err := ra.check(named(fs, "targets")); err != nil {
		return nil, usageOf(reproName, err)
	}

	return ra, nil
}

// check refuses a post-release run that does not state its inputs.
func (ra *reproArgs) check(targetsGiven bool) error {
	// A --targets that was GIVEN and is empty is refused, never read as
	// "every target" (.github#637, stele#223): omitting the flag is the
	// claim that the rebuild covered the whole scope, and a matrix that
	// rendered nothing into it would make that claim by accident.
	if targetsGiven && strings.TrimSpace(ra.targets) == "" {
		who := ra.class
		if who == "" {
			who = "the rebuild"
		}

		return fmt.Errorf("%s declares no rebuild target — an undeclared population judges every target the class"+
			" published", who)
	}

	if err := checkReleaseNamed(ra.repo, ra.tag); err != nil {
		return err
	}

	switch {
	case ra.released == "":
		return errors.New("--released is required")
	case ra.rebuilt == "":
		return errors.New("--rebuilt is required")
	}

	return nil
}

// checkReleaseNamed refuses a run of either form that does not say
// which release is under rebuild.
func checkReleaseNamed(repo, tag string) error {
	switch {
	case !strings.Contains(repo, "/"):
		return errors.New("--repo must be owner/repo")
	case tag == "":
		return errors.New("--tag is required")
	}

	return nil
}

// runRepro runs the post-release form.
func runRepro(ctx context.Context, e *env, ra *reproArgs) error {
	pop, err := reproSubjects(ra.released, &ra.policy,
		reproScope{class: ra.class, targets: declaredTargets(ra.targets)})
	if err != nil {
		return usageOf(reproName, fmt.Errorf("released: %w", err))
	}

	built, err := digestManifest(ra.rebuilt)
	if err != nil {
		return usageOf(reproName, fmt.Errorf("rebuilt: %w", err))
	}

	subjects := pop.comparison()

	out := e.progress(ra.jsonOut)

	// Loud, never inferred: a caller that asked for one class and did
	// not get it must read what the population became, not deduce it
	// from a count.
	if pop.unmet != "" {
		out.logf("repro: %s", pop.unmetSaid(ra.class))
	}

	divergences := verify.Repro(
		verify.ReproSets{Judged: subjects, Rebuilt: built, Published: pop.published()}, out.logf,
	)
	if out.err != nil {
		return asOutput(out.err)
	}

	// The comparison is one recorded check per released artifact:
	// verify carries no exceptions (below), so the journal's coverage
	// answers nothing here — but a finding still reaches a report
	// through the one door, whichever verb sealed it.
	j := report.NewJournal()
	for i := range subjects {
		j.Check(subjects[i].Name, "repro")
	}

	for _, d := range divergences {
		j.Check(d.Name, "repro/"+d.Kind).
			DivergedFrom(d.Released, d.Rebuilt, "the rebuild did not reproduce the release")
	}

	// A declared target this release's own typing cannot place is a
	// target the run could not judge, and it is reported BY NAME: the
	// population's shortfall seals CANNOT_JUDGE, and the finding says
	// which target and why. A count could say neither.
	for _, t := range pop.unanswered() {
		j.Check(t, "repro/"+verify.ReproUntypedTarget).Diverged(pop.untypedCause())
	}

	rep := report.Seal("verify repro", ra.repo+"@"+ra.tag, pop.population(),
		j, report.NoCanary(), report.NoJudgedSet(), pop.facts(len(built))...)

	return e.emitReport(ctx, rep, ra.jsonOut)
}

// reproForm refuses a run that mixes the two forms' flags. A run is one
// form: the post-release form's flags under --classes, or the
// pre-release form's without it, would be read by nobody, which is a
// silent answer to a question the caller thought it asked.
func reproForm(fs *flag.FlagSet) error {
	pre := named(fs, "classes")

	postReleaseOnly := []string{"released", "rebuilt", "class", "targets"}
	preReleaseOnly := []string{"first", "rebuild", "rehearsal"}

	for _, name := range postReleaseOnly {
		if pre && named(fs, name) {
			return fmt.Errorf("--%s belongs to the post-release form; --classes is the pre-release form", name)
		}
	}

	for _, name := range preReleaseOnly {
		if !pre && named(fs, name) {
			return fmt.Errorf("--%s belongs to the pre-release form, which --classes names", name)
		}
	}

	return nil
}

// named reports whether a flag was given on the command line at all —
// the one way to tell an empty value from an absent one.
func named(fs *flag.FlagSet, name string) bool {
	given := false

	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			given = true
		}
	})

	return given
}

// declaredTargets splits the --targets declaration WITHOUT dropping
// blanks. splitTypes, which reads a vocabulary list one verb over, is
// right there and wrong here: a caller whose matrix rendered an empty
// element has a declaration with a hole in it, and a split that
// swallowed the hole would narrow the judged population by exactly the
// value nobody noticed was missing. An empty FLAG is the absence of a
// declaration and stays that.
func declaredTargets(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}

	var out []string

	for part := range strings.SplitSeq(s, ",") {
		out = append(out, strings.TrimSpace(part))
	}

	return out
}

// The two ways a released manifest's build subjects become known,
// reported as a fact so a reader of the verdict knows which one
// answered.
const (
	// typingManifest: the manifest typed its own entries.
	typingManifest = "manifest"
	// typingPolicy: an untyped manifest, classified through the org's
	// declared evidence vocabulary.
	typingPolicy = "policy"
)

// What the judged population COVERS, reported as a fact for the same
// reason the typing is: a verdict over one class and a verdict over
// the whole release are different claims, and a reader must never
// have to infer which one it is holding.
//
// scopeWholeRelease is every build subject the release published —
// because no class was asked for, or because one was and the released
// manifest could not answer it. WHICH of those two is a separate fact
// below, never a second half spliced into this string: a value a
// reader has to split is two facts wearing one name.
const scopeWholeRelease = "whole-release"

// Why a requested class scope went unmet, reported beside the scope
// and only when there was a request to miss. The population stays the
// whole release and the verdict says nothing about that class alone,
// which is the honest reading and must be STATED rather than left
// looking like a scoped one.
//
// The vocabulary is closed at one entry: a released manifest either
// carries the class answer or it does not, and which KIND of manifest
// could not answer — one below the schema that types it, or one with
// no typing at all — is already the subjectTyping fact beside it. A
// second spelling of that here would be the same two-facts-one-name
// defect one field over.
const unmetNoClassAnswer = "no-class-answer"

// reproScope is what the caller asked to have judged: the class its
// rebuild covered, the targets it declared, or neither. One value,
// because a population is described by the whole of it — a reader of
// half of it cannot say what was under test.
type reproScope struct {
	class   string
	targets []string
}

// reproTyping is what the released manifest could ANSWER for this
// run. Both answers are read from the document's own schema doors,
// never inferred from the data it carries: "no artifact carries this
// target" and "this document has no target field" are different
// facts, and a run that conflated them would report a stale matrix
// value and an old release identically.
type reproTyping struct {
	// source names which typing drew the build subjects, reported as
	// a fact: typingManifest or typingPolicy.
	source string
	// classScoped: the class the caller asked for was honoured.
	classScoped bool
	// targetsTyped: this document says which target produced each
	// artifact.
	targetsTyped bool
}

// reproPopulation is the released set a rebuild is judged against and
// how it was drawn: which typing answered, what the set covers, and
// why that is not what was asked for where it is not. One value,
// because they travel together into one sealed report and a caller
// holding some of them has a verdict it cannot describe.
type reproPopulation struct {
	artifacts []population.Artifact
	// release is every build subject the release published, before any
	// narrowing. It answers a different question from the judged set —
	// what the release SHIPPED, not what is under test — and an
	// artifact outside the scope must reach the comparison as neither
	// absent nor extra, but as nothing at all.
	release []population.Artifact
	typing  string
	scope   string
	unmet   string
	// declared is the resolved rebuild-target population, nil when the
	// caller declared no targets. Non-nil, it — not the artifact count
	// — is what the seal's coverage rests on: the run judges what was
	// declared to be under test.
	declared *population.TargetSet
	// targetsTyped carries the released manifest's own answer to
	// whether it types targets at all, which is the CAUSE a reader
	// needs when a declared target could not be placed.
	targetsTyped bool
}

// comparison renders the judged population as the subjects the
// reproducibility comparison takes.
func (p *reproPopulation) comparison() []verify.Subject { return asSubjects(p.artifacts) }

// published renders every build subject the release shipped, which is
// what an extra artifact is measured against.
func (p *reproPopulation) published() []verify.Subject { return asSubjects(p.release) }

// asSubjects is the one rendering of released artifacts as comparison
// subjects, shared by both sets so they cannot become two readings of
// one shape.
func asSubjects(artifacts []population.Artifact) []verify.Subject {
	out := make([]verify.Subject, 0, len(artifacts))
	for _, a := range artifacts {
		out = append(out, verify.Subject{Name: a.Name, SHA256: a.SHA256})
	}

	return out
}

// unanswered names the declared targets this release could not place.
func (p *reproPopulation) unanswered() []string {
	if p.declared == nil {
		return nil
	}

	return p.declared.Unanswered()
}

// unmetSaid is the sentence a caller that asked for a class and did
// not get it must read. What the population BECAME is half of it, and
// a declaration of targets changes that half: a manifest that cannot
// say which class built an artifact cannot say which target did
// either, so the run holds a declaration it can place nothing in
// rather than widening to every build subject the release published.
func (p *reproPopulation) unmetSaid(class string) string {
	if p.declared != nil {
		return fmt.Sprintf("the released manifest carries no class answer, so %s cannot be scoped —"+
			" and it can place no declared target either", class)
	}

	return fmt.Sprintf("the released manifest carries no class answer, so %s cannot be scoped:"+
		" judging every build subject the release published", class)
}

// untypedCause says WHY a declared target could not be placed, and
// the two causes are opposite: a release published before targets
// were typed cannot answer for any target, while a release that types
// them and does not carry this one was never built for it. The first
// is fixed by the publisher, the second by the caller's matrix.
func (p *reproPopulation) untypedCause() string {
	if !p.targetsTyped {
		return "the released manifest types no targets, so no declared target can be placed in it"
	}

	return "no artifact in the judged scope was built for this target"
}

// population is the coverage claim the seal rests on. Where targets
// were declared it counts THEM — the declaration is the population,
// and a declared target that could not be placed short-covers the run
// into CANNOT_JUDGE. Where none were, it counts the artifacts the
// released manifest enumerated, unchanged.
func (p *reproPopulation) population() report.Population {
	if p.declared == nil {
		return report.PopulationFromEvidence(len(p.artifacts), p.describe())
	}

	return p.declared.Population(p.describe())
}

// describe names the population for the report — the scope in words,
// beside the count the seal carries.
func (p *reproPopulation) describe() string {
	scope := ""
	if p.scope != scopeWholeRelease {
		scope = p.scope + " "
	}

	if p.declared != nil {
		return "declared " + scope + "rebuild targets"
	}

	return "released " + scope + "build subjects under rebuild"
}

// facts renders what this population is, for the seal. The target
// facts appear only where targets were declared, and the unmet reason
// only where a request went unhonoured: a fact whose absence is the
// answer beats a fact carrying a word for "nothing to report".
//
// judgedArtifacts rides only beside a declared target population,
// where the count in the seal is targets rather than artifacts. Where
// it is artifacts already, repeating it here would be one fact spelled
// twice.
func (p *reproPopulation) facts(rebuilt int) []report.Fact {
	facts := []report.Fact{
		{Name: "rebuiltArtifacts", Value: strconv.Itoa(rebuilt)},
		{Name: "subjectTyping", Value: p.typing},
		{Name: "classScope", Value: p.scope},
	}

	if p.unmet != "" {
		facts = append(facts, report.Fact{Name: "classScopeUnmet", Value: p.unmet})
	}

	if p.declared == nil {
		return facts
	}

	return append(facts,
		report.Fact{Name: "targetScope", Value: strings.Join(p.declared.Declared(), ",")},
		report.Fact{Name: "judgedArtifacts", Value: strconv.Itoa(len(p.artifacts))})
}

// reproSubjects reads the released manifest whole and returns the
// build subjects alone, with the source of that classification and
// what the resulting population covers.
//
// The two formats are told apart by the FIRST byte, never by trying
// one and falling back to the other: a typed manifest whose schema or
// shape this build refuses must refuse the walk, and a fallback would
// launder that refusal into a text parse that happens to fail
// differently.
func reproSubjects(path string, policyAt *policyFlag, scope reproScope) (*reproPopulation, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the manifest path is operator-supplied by design
	if err != nil {
		return nil, err //nolint:wrapcheck // reported under the flag's own name by the caller
	}

	if bytes.HasPrefix(bytes.TrimLeft(raw, " \t\r\n"), []byte("{")) {
		return reproFromManifest(raw, scope)
	}

	listed, err := parseManifest(string(raw))
	if err != nil {
		return nil, err
	}

	if policyAt.path == "" {
		return nil, errors.New("this manifest carries no typing, so --policy is required: which" +
			" assets are build subjects can only come from the org's declared evidence vocabulary")
	}

	doc, err := policyAt.load()
	if err != nil {
		return nil, err
	}

	ev, err := doc.Assert().EvidenceSection()
	if err != nil {
		return nil, err
	}

	var subjects []population.Artifact

	for _, s := range listed {
		if ev.Classify(s.Name) == evidence.TypeBuildSubject {
			subjects = append(subjects, population.Artifact{Name: s.Name, SHA256: s.SHA256})
		}
	}

	// A sha256sum manifest names assets and nothing else. It cannot
	// say which class built one or which target produced it, and it
	// does not carry the release's declared class list either — so a
	// narrowing asked for here is neither honoured nor refused, it is
	// unanswerable, and the verdict says exactly that. Nothing narrows,
	// so what it published and what is under test are one set.
	return newReproPopulation(subjects, subjects, scope, reproTyping{source: typingPolicy})
}

// reproFromManifest draws the population from a typed evidence
// manifest — its own answer, read rather than re-derived.
func reproFromManifest(raw []byte, scope reproScope) (*reproPopulation, error) {
	doc, err := evidence.Parse(raw)
	if err != nil {
		return nil, err
	}

	// A class the release never shipped refuses rather than sealing
	// over the population of zero it would otherwise draw: zero is an
	// honest CANNOT_JUDGE for a class that built nothing, and a
	// misspelling that seals the same way is a verdict nobody asked
	// for.
	if scope.class != "" && !doc.Declares(scope.class) {
		return nil, fmt.Errorf("this release declared no class %q — it shipped %s",
			scope.class, strings.Join(doc.Classes, ", "))
	}

	released := doc.Subjects()
	typed := released
	typing := reproTyping{source: typingManifest, targetsTyped: doc.Targets()}

	if scope.class != "" {
		if of, ok := doc.SubjectsOf(scope.class); ok {
			typed, typing.classScoped = of, true
		}
	}

	return newReproPopulation(asArtifacts(released), asArtifacts(typed), scope, typing)
}

// asArtifacts renders manifest assets for the population door — the
// one conversion, so the released set and the narrowed one cannot
// arrive shaped differently.
func asArtifacts(assets []evidence.Asset) []population.Artifact {
	out := make([]population.Artifact, 0, len(assets))
	for _, a := range assets {
		out = append(out, population.Artifact{Name: a.Name, SHA256: a.SHA256, Target: a.Target})
	}

	return out
}

// newReproPopulation assembles the judged set and names what it
// covers. The ONE constructor, so the scope, the unmet reason and the
// declared targets cannot be set apart from the artifacts they
// describe — they are several facts, but they answer one question and
// a caller holding a half-filled set has a verdict it cannot state.
//
// released is every build subject the release published; scoped is
// what the class narrowing left of it, which is the same slice where
// no class was asked for or none could be honoured. The two
// narrowings then compose in the order they were built: the declared
// targets are resolved against the class's artifacts — class ∩
// declared targets, which is the set the caller said was under test.
func newReproPopulation(
	released, scoped []population.Artifact, scope reproScope, typing reproTyping,
) (*reproPopulation, error) {
	p := &reproPopulation{
		artifacts:    scoped,
		release:      released,
		typing:       typing.source,
		scope:        scopeWholeRelease,
		targetsTyped: typing.targetsTyped,
	}

	switch {
	case scope.class == "":
	case typing.classScoped:
		p.scope = scope.class
	default:
		p.unmet = unmetNoClassAnswer
	}

	if len(scope.targets) == 0 {
		return p, nil
	}

	// The declared population is enumerated in ONE place (stele#153,
	// at release grain stele#223): this verb holds the resolved set,
	// never the means to build a second one beside it.
	set, err := population.TargetScope{Targets: scope.targets}.Resolve(scoped)
	if err != nil {
		return nil, err
	}

	p.declared, p.artifacts = set, set.Artifacts()

	return p, nil
}

// verifyOutcome carries what a completed mode proved, for the report:
// the population it covered and the facts worth reporting beside the
// verdict. Built only by the mode runners from verdict accessors —
// never from unverified inputs.
type verifyOutcome struct {
	pop   report.Population
	facts []report.Fact
}

// sealVerifyReport turns a mode's outcome (or refusal) into the one
// sealed report --json emits. A refusal is a FAIL over the declared
// population with the engine's message as the finding; a refusal
// before any population existed (an empty subject manifest) seals as
// CANNOT_JUDGE by the population rule, which is the honest reading.
func sealVerifyReport(va *verifyArgs, outcome *verifyOutcome, err error) *report.Report {
	subject := va.coords.Slug()
	if va.tag != "" {
		subject += "@" + va.tag
	}

	target := "verify " + va.mode

	// What the run trusted travels with every verdict, clean or
	// refused: a verification document that does not name its trust
	// material has not said what it proved.
	trusted := va.root.facts()

	// `verify` carries NO exceptions, by law rather than by omission
	// (#147): it proves one artifact for a stranger, and an org file
	// that could say "ignore this failure" would be a lie about the
	// artifact. Written-down defects belong to the corpus walk, which
	// judges immutable history — assert's question, not this one's.
	j := report.NewJournal()

	if err == nil {
		return report.Seal(target, subject, outcome.pop, j, report.NoCanary(), report.NoJudgedSet(),
			append(trusted, outcome.facts...)...)
	}

	j.Check(subject, va.mode).Diverged(err.Error())

	return report.Seal(target, subject, declaredPop(va), j,
		report.NoCanary(), report.NoJudgedSet(), trusted...)
}

// declaredPop reports what a refused run HAD under test: the subject
// manifest for the release modes, the one branch ref for the walks.
func declaredPop(va *verifyArgs) report.Population {
	if va.mode == modeRelease || va.mode == modeVSA {
		return report.PopulationFromEvidence(len(va.subjectList), "release subjects")
	}

	if va.mode == modeSourceVSA {
		return report.PopulationFromEvidence(1, "release tag")
	}

	return report.PopulationFromEvidence(1, "branch ref under walk")
}

// parseVerifyArgs parses flags, loads and validates every file input
// and builds the trust boundary — all refusals land here, before any
// verification starts.
func parseVerifyArgs(ctx context.Context, e *env, mode string, args []string) (*verifyArgs, error) {
	va := &verifyArgs{mode: mode}

	fs := flag.NewFlagSet("stele verify "+mode, flag.ContinueOnError)
	va.policy.register(fs, " (required)")
	va.root.register(fs)
	fs.StringVar(&va.repo, "repo", "", "owner/repo under verification (required)")
	fs.BoolVar(&va.jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")
	fs.BoolVar(&va.noRetry, "no-retry", false,
		"fail fast on store reads instead of waiting out publication propagation (auditing history)")

	switch mode {
	case modeRelease, modeVSA:
		fs.StringVar(&va.tag, "tag", "", "release tag (required)")
		fs.StringVar(&va.subjects, "subjects", "",
			"sha256sum manifest of release subjects; absent, derived from the release's own evidence"+
				" (needs the policy's evidence section)")
		fs.StringVar(&va.sboms, "sboms", "",
			"sha256sum manifest of the release's SBOM assets — the decision candidates (release mode);"+
				" absent, derived from the release's own evidence (needs the policy's evidence section)")
		fs.StringVar(&va.inventories, "inventories", "", inventoriesUsage+
			" (release mode; absent with --sboms absent, derived with them)")
		fs.StringVar(&va.signerPin, "signer-digest", "",
			"commit digest the signer identity is pinned at; absent, derived from the trees at the tag")
		fs.StringVar(&va.machineryPin, "machinery-digest", "",
			"commit digest the verifier/decision identities are pinned at; absent, derived from the trees at the tag")
	case modeSourceVSA:
		registerSourceVSAFlags(fs, va)
	case modeChain:
		fs.StringVar(&va.gitDir, "git-dir", "", "local clone with the branch and its notes ref fetched (required)")
		fs.StringVar(&va.ref, "ref", "refs/heads/main", "fully qualified ref of the protected branch to walk")
	}

	if err := e.parse(fs, args); err != nil {
		return nil, err
	}

	if err := va.load(ctx, e); err != nil {
		return nil, usageOf(fs.Name(), err)
	}

	return va, nil
}

// load reads and validates the file-backed inputs.
func (va *verifyArgs) load(ctx context.Context, e *env) error {
	owner, repo, ok := strings.Cut(va.repo, "/")
	if !ok || owner == "" || repo == "" {
		return errors.New("--repo must be owner/repo")
	}

	va.coords = verify.Coords{Owner: owner, Repo: repo, Tag: va.tag}

	if va.policy.path == "" {
		return errors.New("--policy is required")
	}

	doc, err := va.policy.load()
	if err != nil {
		return err
	}

	va.p, va.evidence = doc.Verify(), doc.Evidence

	rootJSON, err := va.root.resolve(ctx, e.resolveTrustedRoot)
	if err != nil {
		return err
	}

	va.bv, err = e.newBundleVerifier(rootJSON)
	if err != nil {
		return err
	}

	switch va.mode {
	case modeRelease:
		if err := va.loadSubjects(); err != nil {
			return err
		}

		return va.loadSBOMs()
	case modeVSA:
		return va.loadSubjects()
	case modeSourceVSA:
		return va.loadSourceVSA()
	default: // chain — the mode switch upstream admits no other value
		return va.checkWalk()
	}
}

// checkWalk refuses a chain walk with no clone, or no declared source,
// to walk.
func (va *verifyArgs) checkWalk() error {
	switch {
	case va.gitDir == "":
		return errors.New("--git-dir is required")
	case va.p.Source == nil:
		return errors.New("the policy declares no source section — the chain walk needs one")
	}

	return nil
}

// loadSubjects reads the release's subject manifest — the bytes the
// release claims, which every provenance check is held against.
func (va *verifyArgs) loadSubjects() error {
	if va.subjects == "" {
		if va.evidence == nil {
			return errors.New("--subjects is required: the policy declares no evidence section, which is what says" +
				" where a release states its subjects")
		}

		return nil
	}

	manifest, err := os.ReadFile(va.subjects)
	if err != nil {
		return fmt.Errorf("reading the subject manifest: %w", err)
	}

	va.subjectList, err = parseManifest(string(manifest))

	return err
}

// loadSBOMs reads the decision candidates and, when the release
// declares one, its inventory plan — the decision's denominator.
func (va *verifyArgs) loadSBOMs() error {
	if va.sboms == "" {
		if va.evidence == nil {
			return errors.New("--sboms is required: the policy declares no evidence section, which is what says" +
				" where a release states its SBOM assets")
		}
	} else {
		manifest, err := os.ReadFile(va.sboms)
		if err != nil {
			return fmt.Errorf("reading the SBOM manifest: %w", err)
		}

		if va.sbomList, err = parseManifest(string(manifest)); err != nil {
			return err
		}
	}

	if va.inventories == "" {
		return nil
	}

	manifest, err := os.ReadFile(va.inventories)
	if err != nil {
		return fmt.Errorf("reading the inventory plan: %w", err)
	}

	va.inventoryList, err = parsePlan(string(manifest))

	return err
}

// inventoriesUsage is the one spelling of what the plan input IS,
// stated where both modes read it: the flag exists on `verify
// release` and `emit vsa` because they run the same engine, and two
// descriptions of one input drift.
const inventoriesUsage = "sha256sum manifest of the release's PLANNED inventory documents — " +
	"the inventory plan as digests, each owing its own release decision; " +
	"absent declares a release with no plan, judged under the whole-release decision invariant"

// parsePlan reads the inventory plan manifest — the same sha256sum
// shape as every other manifest input, because the plan reaches the
// engine as digests. A plan document that names nothing is refused:
// declaring a plan and planning nothing is not the same claim as
// declaring no plan, and only the second one may soften the gate.
func parsePlan(text string) ([]verify.Subject, error) {
	planned, err := parseManifest(text)
	if err != nil {
		return nil, err
	}

	if len(planned) == 0 {
		return nil, errors.New(
			"the inventory plan names no document — a declared plan that plans nothing is not an absent plan",
		)
	}

	return planned, nil
}

// parseManifest reads a sha256sum manifest: "<64 hex>  <name>" per
// line, the exact format the build writes and the signer attests —
// through the one record reader (internal/published), so every
// manifest input is held to 64 lowercase hex and a whitespace-free
// name, as the shell it replaced held its records.
func parseManifest(text string) ([]verify.Subject, error) {
	files, err := published.ParseFiles(text)
	if err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}

	subjects := make([]verify.Subject, 0, len(files))
	for _, f := range files {
		subjects = append(subjects, verify.Subject{Name: f.Name, SHA256: f.SHA256})
	}

	return subjects, nil
}

// runVerify runs the selected mode against real dependencies and
// reports what it proved.
func runVerify(ctx context.Context, e *env, va *verifyArgs, out *latch) (*verifyOutcome, error) {
	if va.mode == modeRelease || va.mode == modeVSA {
		if err := va.derive(ctx, e, out); err != nil {
			return nil, err
		}
	}

	pins := verify.Pins{Signer: va.signerPin, Machinery: va.machineryPin}

	switch va.mode {
	case modeRelease:
		sboms := verify.SBOMs{Assets: va.sbomList, Planned: va.inventoryList}

		verdict, err := verify.Release(
			ctx, va.p, va.coords, va.subjectList, sboms, pins,
			verify.NewStoreView(e.newStore(va.noRetry)), va.bv, out.logf,
		)
		if err != nil {
			return nil, err
		}

		return &verifyOutcome{
			pop:   report.PopulationFromEvidence(len(va.subjectList), "release subjects"),
			facts: []report.Fact{{Name: factSourceRevision, Value: verdict.SourceRevision()}},
		}, nil
	case modeVSA:
		// The empty demand, never nil: a stranger has no evidence
		// classes, and gets the whole universal obligation.
		verdict, err := verify.VSA(
			ctx, va.p, va.coords, va.subjectList, pins, verify.NewStoreView(e.newStore(va.noRetry)), va.bv, out.logf,
			&verify.EnrichmentDemand{},
		)
		if err != nil {
			return nil, err
		}

		facts := []report.Fact{{Name: "verifiedLevels", Value: strings.Join(verdict.Levels(), " ")}}

		// The commit the release was built from, as the verified
		// enrichment claims it — present only where the policy
		// declares that obligation, because a verdict alone does not
		// carry it.
		if rev := verdict.SourceRevision(); rev != "" {
			facts = append(facts, report.Fact{Name: factSourceRevision, Value: rev})
		}

		return &verifyOutcome{
			pop:   report.PopulationFromEvidence(len(va.subjectList), "release subjects"),
			facts: facts,
		}, nil
	case modeSourceVSA:
		return runSourceVSA(ctx, e, va, out)
	default: // chain — the mode switch upstream admits no other value
		return runWalk(ctx, e, va, out)
	}
}

// runWalk runs the chain walk. The honest computed level moved to
// `stele level source` — one level computation, in the package that
// owns the ladder.
func runWalk(ctx context.Context, e *env, va *verifyArgs, out *latch) (*verifyOutcome, error) {
	branch, err := va.p.Source.Branch(va.ref)
	if err != nil {
		return nil, fmt.Errorf("verify: %w", err)
	}

	h, err := e.openHistory(ctx, va.gitDir, branch)
	if err != nil {
		return nil, err
	}

	verdict, err := verify.Chain(va.p, va.coords.Repository(), branch, h, va.bv, out.logf)
	if err != nil {
		return nil, err
	}

	facts := []report.Fact{{Name: "links", Value: strconv.Itoa(verdict.Links())}}

	// Where the chain changed its source-signing identity (stele#389):
	// the walk's log line reaches stderr, so the report carries it for
	// a ledger to record. Present only when the chain changed.
	if rev := verdict.IdentityChangedAt(); rev != "" {
		facts = append(facts, report.Fact{Name: "identityChangedAt", Value: rev})
	}

	return &verifyOutcome{
		pop:   report.PopulationFromEvidence(1, "branch ref under walk"),
		facts: facts,
	}, nil
}
