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
	"github.com/monumental-archive/stele/internal/oci"
	"github.com/monumental-archive/stele/internal/osv"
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

// The effect seams, swapped only by tests.
//
//nolint:gochecknoglobals // test seams, written only by test setup
var (
	newOCIReader = func() oci.Reader { return oci.Client{} }

	newScanner = func() osv.Scanner { return osv.Runner{} }

	newAttestor = func(forge gh.Forge, bv verify.BundleVerifier, issuer string) assert.Attestor {
		return storeAttestor{forge: forge, bv: bv, issuer: issuer}
	}

	newForge = func() gh.Forge { return gh.New(forgeToken()) }

	// newGitSession builds the session a walk reads git objects through
	// (stele#384): every repository fetched once, from the same forge
	// server the forge reads go to and with the same credential.
	newGitSession = func(want gitfetch.Want, log func(string, ...any)) *gitfetch.Session {
		return &gitfetch.Session{
			Remote: gitfetch.GitHubRemote(gh.DefaultServer), Token: forgeToken(), Want: want, Log: log,
		}
	}
)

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
func closeSession(s *gitfetch.Session, stderr io.Writer) {
	if err := s.Close(); err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\n", err) //nolint:errcheck // the run's verdict is already written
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
no source (--org|--repo --policy --verify-policy
[--debt])`},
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
	owner, repo, subjectDigest string, candidates []assert.Candidate, predicateType string,
) error {
	hex := strings.TrimPrefix(subjectDigest, "sha256:")

	bundles, err := a.forge.Attestations(owner, repo, hex)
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

// depthRefusal is the usage refusal a depth request earns, "" when it
// earns none. Asking for full depth without the trust authority is
// refused, never a shallower walk that looks like the deep one. And
// full depth resolves each release's pins through git (stele#384),
// while a forge snapshot holds no git objects: a replay would fetch
// them live, and a capture would claim a run it did not record — so
// both refuse, naming what to run instead.
func depthRefusal(depth, verifyPolicyPath, snapshotDir, captureDir string) string {
	switch {
	case depth != depthPresence && depth != depthFull:
		return fmt.Sprintf("--depth %q is not a depth (presence, full)", depth)
	case depth == depthFull && verifyPolicyPath == "":
		return "--verify-policy is required with --depth full: it names the trust identities"
	case depth == depthFull && snapshotDir != "":
		return "--snapshot cannot replay --depth full: the release pins are read through git, and a" +
			" snapshot holds no git objects — run --depth full against the live forge, or replay at presence depth"
	case depth == depthFull && captureDir != "":
		return "--capture cannot record --depth full: the release pins are read through git, and a" +
			" capture records no git objects — capture at presence depth, or run --depth full without --capture"
	default:
		return ""
	}
}

// assertEvidence runs the evidence-completeness walk: policy loaded,
// the forge chosen (live, snapshot replay, or capture-through), the
// contract sources stacked manifest-first, the debt file parsed into
// declared exceptions.
func assertEvidence(args []string, stdout, stderr io.Writer) int {
	var (
		jsonOut                   bool
		org, policyPath, debtPath string
		repo                      string
		root                      rootFlags
		pins                      basePins
		depth, verifyPolicyPath   string
		snapshotDir, captureDir   string
	)

	flags := flag.NewFlagSet("stele assert evidence", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&org, "org", "", "organisation whose releases are walked (this or --repo)")
	flags.StringVar(&repo, "repo", "",
		"owner/name whose releases are walked — the single-repository population (this or --org)")
	flags.StringVar(&policyPath, "policy", "", "path to the committed assert policy (required)")
	debtFlag(flags, &debtPath)
	root.register(flags)
	flags.Var(&pins, "base-pins",
		"override one pin-file scope's committed file: <scope>=<path>, repeatable"+
			" (each scope defaults to its own baseImages.scopes[].pinFile)")
	flags.StringVar(&depth, "depth", depthPresence,
		"presence (default) or full — full re-verifies every covered release through the verify engine (#4)")
	flags.StringVar(&verifyPolicyPath, "verify-policy", "",
		"path to the committed verify policy (required with --depth full: it names the trust identities)")
	flags.StringVar(&snapshotDir, "snapshot", "", "replay a captured snapshot directory instead of the live API")
	flags.StringVar(&captureDir, "capture", "", "record every live answer into this directory while walking")
	flags.BoolVar(&jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := flags.Parse(args); err != nil {
		return exitUsage
	}

	usageFail := func(msg string) int {
		if _, err := fmt.Fprintf(stderr, "stele assert evidence: %s\n", msg); err != nil {
			return exitIO
		}

		return exitUsage
	}

	switch {
	case org == "" && repo == "":
		return usageFail("--org or --repo is required")
	case org != "" && repo != "":
		return usageFail("--org and --repo are exclusive: one population, named once")
	case repo != "" && !strings.Contains(repo, "/"):
		return usageFail("--repo must be owner/name")
	case policyPath == "":
		return usageFail("--policy is required")
	case snapshotDir != "" && captureDir != "":
		return usageFail("--snapshot and --capture are exclusive: replay reads, capture writes")
	}

	// Depth is validated before anything is opened.
	if refusal := depthRefusal(depth, verifyPolicyPath, snapshotDir, captureDir); refusal != "" {
		return usageFail(refusal)
	}

	pf, err := os.Open(policyPath) //nolint:gosec // the policy path is operator-supplied by design
	if err != nil {
		return usageFail(err.Error())
	}
	defer pf.Close() //nolint:errcheck // read-only close

	pol, err := assert.LoadPolicy(pf)
	if err != nil {
		return usageFail(err.Error())
	}

	j, code := openJournal(debtPathFor(pol, debtPath), targetEvidence, stderr)
	if code != exitOK {
		return code
	}

	forge := newForge()
	if snapshotDir != "" {
		forge = gh.Snapshot{Dir: snapshotDir}
	} else if captureDir != "" {
		forge = gh.Capture{Live: forge, Dir: captureDir}
	}

	src := contractSources(pol.Evidence, forge)

	// One run, one root of trust: both halves that verify are handed
	// the same document, resolved once. Re-resolving per half could
	// hand two halves of one verdict two different trust anchors.
	var rootJSON []byte

	if depth == depthFull || storeHalvesDeclared(pol) {
		var rerr error
		if rootJSON, rerr = root.resolve(); rerr != nil {
			return usageFail(rerr.Error())
		}
	}

	attestor, pinFiles, serr := loadStoreInputs(pol, forge, rootJSON, pins)
	if serr != nil {
		return usageFail(serr.Error())
	}

	// The full-depth leg (#4): the walk hands every covered release to
	// the verify engine, so it needs the trust authority (the verify
	// policy) and the cryptographic boundary.
	var full *assert.FullDepth

	out := &latch{w: stdout}
	if jsonOut {
		out = &latch{w: stderr}
	}

	if depth == depthFull {
		owesSource := pol.Evidence.SourceVerdictFromVersion != nil

		fd, closeAll, derr := openFullDepth(verifyPolicyPath, rootJSON, owesSource, out.logf)
		if derr != nil {
			return usageFail(derr.Error())
		}
		defer closeAll(stderr)

		full = fd
	}

	scope := population.Scope{Org: org, Repo: repo}

	pop, perr := resolvePopulation(scope, forge, pol.Population)
	if perr != nil {
		return refuseToStart(targetEvidence, scope.Subject(), perr, jsonOut, stdout, stderr)
	}

	rep, err := assert.Evidence(pol, pop, forge, src, attestor, j, pinFiles, full, out.logf, root.facts()...)
	if out.err != nil {
		return exitIO
	}

	if err != nil {
		rep = refusal(targetEvidence, scope.Subject(), err.Error(),
			report.PopulationFromListing(0, "walk incomplete"))

		if _, werr := fmt.Fprintf(stderr, "%v\n", err); werr != nil {
			return exitIO
		}
	}

	return emitReport(rep, jsonOut, stdout, stderr)
}

// assertPlans runs the pre-publish plans judgment (.github#544's
// structural half): the build legs' inventory plans against the
// policy's planned obligations, judged BEFORE anything ships —
// through the same policy and the same owedFrom semantics the
// post-publish evidence walk reads, so the two legs cannot disagree
// about what a release owes.
func assertPlans(args []string, stdout, stderr io.Writer) int {
	var (
		jsonOut                                        bool
		policyPath, classes, machin, debtPath, setPath string
	)

	flags := flag.NewFlagSet("stele assert plans", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&policyPath, "policy", "", "path to the committed assert policy (required)")
	flags.StringVar(&classes, "classes", "",
		"comma-separated evidence classes this release declares (required)")
	debtFlag(flags, &debtPath)
	flags.StringVar(&machin, "machinery-version", "",
		"machinery version the release rides — the owedFrom epochs are judged against it (required)")
	flags.StringVar(&setPath, "out", "",
		"write the judged plan set here for the derivation leg to iterate; written only on PASS")
	flags.BoolVar(&jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := flags.Parse(args); err != nil {
		return exitUsage
	}

	usageFail := func(msg string) int {
		if _, err := fmt.Fprintf(stderr, "stele assert plans: %s\n", msg); err != nil {
			return exitIO
		}

		return exitUsage
	}

	switch {
	case policyPath == "":
		return usageFail("--policy is required")
	case strings.Trim(classes, ",") == "":
		return usageFail("--classes is required — a judgment over no classes judges nothing")
	case machin == "":
		return usageFail("--machinery-version is required — the owedFrom epochs need it")
	}

	pf, err := os.Open(policyPath) //nolint:gosec // the policy path is operator-supplied by design
	if err != nil {
		return usageFail(err.Error())
	}
	defer pf.Close() //nolint:errcheck // read-only close

	pol, err := assert.LoadPolicy(pf)
	if err != nil {
		return usageFail(err.Error())
	}

	// The plan paths are operator-supplied; a path that will not read
	// is a broken invocation, not a defective build leg, so it refuses
	// as usage rather than judging blind.
	files := make([]assert.PlanFile, 0, flags.NArg())

	for _, path := range flags.Args() {
		content, rerr := os.ReadFile(path) //nolint:gosec // the plan paths are operator-supplied by design
		if rerr != nil {
			return usageFail(rerr.Error())
		}

		files = append(files, assert.PlanFile{Name: path, Content: content})
	}

	j, code := openJournal(debtPathFor(pol, debtPath), targetPlans, stderr)
	if code != exitOK {
		return code
	}

	out := &latch{w: stdout}
	if jsonOut {
		out = &latch{w: stderr}
	}

	rep := assert.Plans(pol, strings.Split(classes, ","), machin, files, j, out.logf)

	if setPath != "" {
		if code := emitJudgedSet(setPath, rep, out); code != exitOK {
			return code
		}
	}

	if out.err != nil {
		return exitIO
	}

	return emitReport(rep, jsonOut, stdout, stderr)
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
//
//nolint:gocritic // unnamedResult: the int is an exit code, cli.Run's established vocabulary
func openJournal(path, target string, stderr io.Writer) (*report.Journal, int) {
	if path == "" {
		return report.NewJournal(), exitOK
	}

	content, err := os.ReadFile(path) //nolint:gosec // the debt path is operator-supplied by design
	if errors.Is(err, fs.ErrNotExist) {
		return report.NewJournal(), exitOK
	}

	if err == nil {
		parsed, perr := report.ParseDebt(content, path)
		if perr == nil {
			return report.NewJournal(parsed...), exitOK
		}

		err = perr
	}

	if _, werr := fmt.Fprintf(stderr, "stele assert %s: %v\n", target, err); werr != nil {
		return nil, exitIO
	}

	return nil, exitUsage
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
// asked for its listing seam here and nowhere else: a forge that
// cannot list an organisation can still serve a single-repository
// scope, and saying so by name beats a walk that quietly covers
// nothing.
func resolvePopulation(
	scope population.Scope, forge gh.Forge, d *population.Declaration,
) (*population.Set, error) {
	lister, ok := forge.(gh.RepoLister)
	if !ok {
		// Not an error here: a single-repository scope needs no
		// listing at all, and the population says so by name when one
		// is actually required.
		return scope.Resolve(nil, d)
	}

	return scope.Resolve(lister, d)
}

// refuseToStart seals and emits the report a walk that never learned
// its own population still owes. A run that cannot name its subjects
// has not judged them, so the population is empty and the verdict is
// CANNOT_JUDGE — never a pass over a set nobody enumerated.
func refuseToStart(target, subject string, err error, jsonOut bool, stdout, stderr io.Writer) int {
	rep := refusal(target, subject, err.Error(),
		report.PopulationFromListing(0, "the population could not be enumerated"))

	if _, werr := fmt.Fprintf(stderr, "%v\n", err); werr != nil {
		return exitIO
	}

	return emitReport(rep, jsonOut, stdout, stderr)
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
func assertInventory(args []string, stdout, stderr io.Writer) int {
	var jsonOut bool

	flags := flag.NewFlagSet("stele assert inventory", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.BoolVar(&jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := flags.Parse(args); err != nil {
		return exitUsage
	}

	if flags.NArg() == 0 {
		if _, err := fmt.Fprintln(stderr,
			"stele assert inventory: at least one inventory document is required — a judgment over none judges"+
				" nothing"); err != nil {
			return exitIO
		}

		return exitUsage
	}

	files := make([]assert.InventoryFile, 0, flags.NArg())

	for _, path := range flags.Args() {
		content, err := os.ReadFile(path) //nolint:gosec // the documents are operator-supplied by design
		files = append(files, assert.InventoryFile{Name: path, Content: content, ReadErr: err})
	}

	out := &latch{w: stdout}
	if jsonOut {
		out = &latch{w: stderr}
	}

	rep := assert.Inventories(files, report.NewJournal(), out.logf)
	if out.err != nil {
		return exitIO
	}

	return emitReport(rep, jsonOut, stdout, stderr)
}

// The scanners the advisories target reads, by the name --scanner
// takes. Absent means govulncheck, so a caller from before the flag
// existed is unchanged (stele#515).
const (
	scannerGovulncheck = "govulncheck"
	scannerCargoDeny   = "cargo-deny"
)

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
func assertAdvisories(args []string, stdout, stderr io.Writer) int {
	var (
		scanPath, vexDir, subject, scanner string
		jsonOut                            bool
	)

	flags := flag.NewFlagSet("stele assert advisories", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&scanPath, "scan", "", "path to the scanner's JSON output (required)")
	flags.StringVar(&scanner, "scanner", scannerGovulncheck,
		"the scanner that wrote --scan: "+scannerGovulncheck+" or "+scannerCargoDeny)
	flags.StringVar(&vexDir, "vex", "", "directory of committed *.openvex.json decisions (required)")
	flags.StringVar(&subject, "subject", "",
		"what this scan covers, named in the report (required)")
	flags.BoolVar(&jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := flags.Parse(args); err != nil {
		return exitUsage
	}

	usageFail := func(msg string) int {
		if _, err := fmt.Fprintf(stderr, "stele assert advisories: %s\n", msg); err != nil {
			return exitIO
		}

		return exitUsage
	}

	switch {
	case scanPath == "":
		return usageFail("--scan is required")
	case vexDir == "":
		return usageFail("--vex is required")
	case subject == "":
		return usageFail("--subject is required: a report names what it judged")
	case scanner != scannerGovulncheck && scanner != scannerCargoDeny:
		return usageFail(fmt.Sprintf("--scanner is %s or %s, not %q", scannerGovulncheck, scannerCargoDeny, scanner))
	}

	decisions, code := loadVEX(vexDir, stderr)
	if code != exitOK {
		return code
	}

	sf, err := os.Open(scanPath) //nolint:gosec // the scan path is operator-supplied by design
	if err != nil {
		return usageFail(err.Error())
	}
	defer sf.Close() //nolint:errcheck // read-only close

	out := &latch{w: stdout}
	if jsonOut {
		out = &latch{w: stderr}
	}

	var (
		rep  *report.Report
		rerr error
	)

	switch scanner {
	case scannerCargoDeny:
		var scan *cargodeny.Scan
		if scan, rerr = cargodeny.Read(sf); rerr == nil {
			rep = assert.CargoAdvisories(subject, scan, decisions, report.NewJournal(), out.logf)
		}
	default:
		var scan *govulncheck.Scan
		if scan, rerr = govulncheck.Read(sf); rerr == nil {
			rep = assert.Advisories(subject, scan, decisions, report.NewJournal(), out.logf)
		}
	}

	if rerr != nil {
		// A scan that did not happen is CANNOT_JUDGE — never a pass
		// over an empty finding set, which is exactly what a truncated
		// or foreign stream would otherwise render as.
		rep = refusal(targetAdvisories, subject, rerr.Error(),
			report.PopulationFromEvidence(0, "no readable "+scanner+" scan"))

		if _, werr := fmt.Fprintf(stderr, "%v\n", rerr); werr != nil {
			return exitIO
		}

		return emitReport(rep, jsonOut, stdout, stderr)
	}

	if out.err != nil {
		return exitIO
	}

	return emitReport(rep, jsonOut, stdout, stderr)
}

// assertImageFacts runs the image-facts target: env contract read and
// refused by name (#82 — a missing input fails by its name, never by
// expanding to nothing), the engine judged, the report sealed out.
func assertImageFacts(args []string, stdout, stderr io.Writer) int {
	var (
		jsonOut  bool
		debtPath string
	)

	flags := flag.NewFlagSet("stele assert image-facts", flag.ContinueOnError)
	flags.SetOutput(stderr)
	// This target reads no policy — the env contract is its whole
	// input — so the debt file is named here or not at all.
	flags.StringVar(&debtPath, "debt", "", "path to the committed debt file (this target reads no policy)")
	flags.BoolVar(&jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := flags.Parse(args); err != nil {
		return exitUsage
	}

	image, digest, facts := os.Getenv("IMAGE"), os.Getenv("DIGEST"), os.Getenv("FACTS")

	for name, v := range map[string]string{"IMAGE": image, "DIGEST": digest, "FACTS": facts} {
		if v == "" {
			if _, err := fmt.Fprintf(stderr, "stele assert image-facts: %s must be set\n", name); err != nil {
				return exitIO
			}

			return exitUsage
		}
	}

	j, code := openJournal(debtPath, targetImageFacts, stderr)
	if code != exitOK {
		return code
	}

	out := &latch{w: stdout}
	if jsonOut {
		out = &latch{w: stderr}
	}

	rep, err := assert.ImageFacts(image, digest, []byte(facts), newOCIReader(), j, out.logf)
	if out.err != nil {
		return exitIO
	}

	if err != nil {
		// Infrastructure refused before the engine could judge: sealed
		// as CANNOT_JUDGE over an empty population, the error carried
		// as the finding — partial sight is reported, never a verdict.
		rep = refusal(targetImageFacts, image+"@"+digest, err.Error(),
			report.PopulationFromEvidence(0, "registry read incomplete"))

		if _, werr := fmt.Fprintf(stderr, "%v\n", err); werr != nil {
			return exitIO
		}
	}

	return emitReport(rep, jsonOut, stdout, stderr)
}

// emitReport writes the sealed report (JSON or the human lines) and
// maps its verdict to the exit code.
func emitReport(rep *report.Report, jsonOut bool, stdout, stderr io.Writer) int {
	if jsonOut {
		if err := rep.Encode(stdout); err != nil {
			return exitIO
		}
	} else {
		// The report names the verb that sealed it, so a line in a log
		// says which run it came from. Taking it from the document
		// rather than from a literal is what keeps a second caller from
		// printing another verb's name over its own output.
		verb, _, _ := strings.Cut(rep.Target(), " ")

		out := &latch{w: stdout}
		findings := rep.Findings()
		for i := range findings {
			out.logf("%s: %s: %s: %s", verb, findings[i].Subject, findings[i].Assertion, findingLine(&findings[i]))
		}

		out.logf("%s: %s", verb, rep.Verdict())

		if out.err != nil {
			return exitIO
		}
	}

	if rep.Verdict() == report.VerdictPass {
		return exitOK
	}

	if rep.Verdict() == report.VerdictFail {
		return exitRefused
	}

	// CANNOT_JUDGE — Seal admits no fourth verdict.
	verb, _, _ := strings.Cut(rep.Target(), " ")
	if _, err := fmt.Fprintf(stderr, "stele %s: the run could not see enough to judge\n", verb); err != nil {
		return exitIO
	}

	return exitBlind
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
func emitJudgedSet(path string, rep *report.Report, out *latch) int {
	if !rep.Passed() {
		out.logf("assert: plans: the verdict is %s — the judged set is not emitted", rep.Verdict())

		return exitOK
	}

	return writeDoc(path, func(w io.Writer) error { return jsonx.Encode(w, rep.Judged()) })
}

// writeDoc places one document at an operator-named path, mapping
// every failure to exitIO: a tool whose job is asserting facts must
// not report success after failing to write what it found. Shared by
// every verb that puts a document beside its report — the shield a
// README renders, the plan set a derivation leg iterates — so the
// placement contract is stated once.
func writeDoc(path string, encode func(io.Writer) error) int {
	f, err := os.Create(path) //nolint:gosec // the path is an operator-supplied flag; writing where asked is the feature
	if err != nil {
		return exitIO
	}

	if err := encode(f); err != nil {
		_ = f.Close() //nolint:errcheck // the encode error is the one that matters

		return exitIO
	}

	if err := f.Close(); err != nil {
		return exitIO
	}

	return exitOK
}

// findingLine renders one finding's substance for the human stream.
func findingLine(f *report.Finding) string {
	if f.Expected != "" || f.Actual != "" {
		return fmt.Sprintf("%s (expected %q, actual %q)", f.Detail, f.Expected, f.Actual)
	}

	return f.Detail
}

// assertBlastRadius runs the SBOM scan walk: policy and VEX decisions
// loaded, the forge and scanner seams resolved, the verdict sealed.
func assertBlastRadius(args []string, stdout, stderr io.Writer) int {
	var (
		jsonOut                 bool
		org, policyPath, vexDir string
		repo, debtPath          string
		snapshotDir, captureDir string
	)

	flags := flag.NewFlagSet("stele assert blast-radius", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&org, "org", "", "organisation whose SBOMs are scanned (this or --repo)")
	flags.StringVar(&repo, "repo", "",
		"owner/name whose SBOMs are scanned — the single-repository population (this or --org)")
	flags.StringVar(&policyPath, "policy", "", "path to the committed assert policy (required)")
	flags.StringVar(&vexDir, "vex", "", "directory of committed *.openvex.json decisions (required)")
	debtFlag(flags, &debtPath)
	flags.StringVar(&snapshotDir, "snapshot", "", "replay a captured snapshot directory instead of the live API")
	flags.StringVar(&captureDir, "capture", "", "record every live answer into this directory while walking")
	flags.BoolVar(&jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := flags.Parse(args); err != nil {
		return exitUsage
	}

	usageFail := func(msg string) int {
		if _, err := fmt.Fprintf(stderr, "stele assert blast-radius: %s\n", msg); err != nil {
			return exitIO
		}

		return exitUsage
	}

	switch {
	case org == "" && repo == "":
		return usageFail("--org or --repo is required")
	case org != "" && repo != "":
		return usageFail("--org and --repo are exclusive: one population, named once")
	case repo != "" && !strings.Contains(repo, "/"):
		return usageFail("--repo must be owner/name")
	case policyPath == "":
		return usageFail("--policy is required")
	case vexDir == "":
		return usageFail("--vex is required")
	case snapshotDir != "" && captureDir != "":
		return usageFail("--snapshot and --capture are exclusive: replay reads, capture writes")
	}

	pf, err := os.Open(policyPath) //nolint:gosec // the policy path is operator-supplied by design
	if err != nil {
		return usageFail(err.Error())
	}
	defer pf.Close() //nolint:errcheck // read-only close

	pol, err := assert.LoadPolicy(pf)
	if err != nil {
		return usageFail(err.Error())
	}

	decisions, code := loadVEX(vexDir, stderr)
	if code != exitOK {
		return code
	}

	forge := newForge()
	if snapshotDir != "" {
		forge = gh.Snapshot{Dir: snapshotDir}
	} else if captureDir != "" {
		forge = gh.Capture{Live: forge, Dir: captureDir}
	}

	out := &latch{w: stdout}
	if jsonOut {
		out = &latch{w: stderr}
	}

	scope := population.Scope{Org: org, Repo: repo}

	pop, perr := resolvePopulation(scope, forge, pol.Population)
	if perr != nil {
		return refuseToStart(targetBlastRadius, scope.Subject(), perr, jsonOut, stdout, stderr)
	}

	j, code := openJournal(debtPathFor(pol, debtPath), targetBlastRadius, stderr)
	if code != exitOK {
		return code
	}

	rep, err := assert.BlastRadius(pol, pop, forge, newScanner(), decisions, j, out.logf)
	if out.err != nil {
		return exitIO
	}

	if err != nil {
		rep = refusal(targetBlastRadius, scope.Subject(), err.Error(),
			report.PopulationFromListing(0, "walk incomplete"))

		if _, werr := fmt.Fprintf(stderr, "%v\n", err); werr != nil {
			return exitIO
		}
	}

	return emitReport(rep, jsonOut, stdout, stderr)
}

// loadVEX parses every committed OpenVEX document in the directory.
// An empty or absent directory decides NOTHING (the vexjoin law); a
// malformed statement refuses, because a reviewed decision that
// parses as nothing decides nothing silently.
//
//nolint:gocritic // unnamedResult: the int is an exit code, cli.Run's established vocabulary
func loadVEX(dir string, stderr io.Writer) (*vexjoin.Decisions, int) {
	decisions, err := readVEXDir(dir)
	if err != nil {
		if _, werr := fmt.Fprintf(stderr, "stele assert blast-radius: %v\n", err); werr != nil {
			return nil, exitIO
		}

		return nil, exitUsage
	}

	return decisions, exitOK
}

// readVEXDir is the shared load: it carries the cause as an error so
// each verb reports the refusal in its own name — a shared loader that
// baked one verb's prefix into the message would misattribute the
// other's failures.
func readVEXDir(dir string) (*vexjoin.Decisions, error) {
	decisions := &vexjoin.Decisions{}

	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return decisions, nil
	}

	if err != nil {
		return nil, fmt.Errorf("vex decisions: %w", err)
	}

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".openvex.json") {
			continue
		}

		doc, rerr := os.ReadFile(dir + "/" + e.Name()) //nolint:gosec // the vex dir is operator-supplied by design
		if rerr != nil {
			return nil, fmt.Errorf("vex decisions: %w", rerr)
		}

		if perr := vexjoin.Parse(decisions, doc, e.Name()); perr != nil {
			return nil, perr
		}
	}

	return decisions, nil
}

// assertTags runs the tag audit (stele#83): policy loaded, the tag
// verifier bound to the trust boundary, the walk sealed out.
func assertTags(args []string, stdout, stderr io.Writer) int {
	var (
		jsonOut               bool
		org, repo, policyPath string
		debtPath              string
		root                  rootFlags
	)

	flags := flag.NewFlagSet("stele assert tags", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&org, "org", "", "organisation whose tags are audited (this or --repo)")
	flags.StringVar(&repo, "repo", "",
		"owner/name whose tags are audited — the single-repository population (this or --org)")
	flags.StringVar(&policyPath, "policy", "", "path to the committed assert policy (required)")
	debtFlag(flags, &debtPath)
	root.register(flags)
	flags.BoolVar(&jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := flags.Parse(args); err != nil {
		return exitUsage
	}

	usageFail := func(msg string) int {
		if _, err := fmt.Fprintf(stderr, "stele assert tags: %s\n", msg); err != nil {
			return exitIO
		}

		return exitUsage
	}

	switch {
	case org == "" && repo == "":
		return usageFail("--org or --repo is required")
	case org != "" && repo != "":
		return usageFail("--org and --repo are exclusive: one population, named once")
	case repo != "" && !strings.Contains(repo, "/"):
		return usageFail("--repo must be owner/name")
	case policyPath == "":
		return usageFail("--policy is required")
	}

	pf, err := os.Open(policyPath) //nolint:gosec // the policy path is operator-supplied by design
	if err != nil {
		return usageFail(err.Error())
	}
	defer pf.Close() //nolint:errcheck // read-only close

	pol, err := assert.LoadPolicy(pf)
	if err != nil {
		return usageFail(err.Error())
	}

	if pol.Tags == nil {
		return usageFail("the policy declares no tags section")
	}

	tv, code := loadTagVerifier(pol, &root, stderr)
	if code != exitOK {
		return code
	}

	out := &latch{w: stdout}
	if jsonOut {
		out = &latch{w: stderr}
	}

	// Every branch, every tag and the ledger, commits-only but for the
	// notes: the ledger annotates branch commits a tag may not reach,
	// and the policy names no branch to narrow it to (stele#384).
	git := newGitSession(gitfetch.Want{Heads: true, NotesRef: *pol.Tags.NotesRef, Tags: true}, out.logf)
	if cerr := git.Check(); cerr != nil {
		return usageFail(cerr.Error())
	}
	defer closeSession(git, stderr)

	forge := newForge()
	scope := population.Scope{Org: org, Repo: repo}

	pop, perr := resolvePopulation(scope, forge, pol.Population)
	if perr != nil {
		return refuseToStart(targetTags, scope.Subject(), perr, jsonOut, stdout, stderr)
	}

	j, code := openJournal(debtPathFor(pol, debtPath), targetTags, stderr)
	if code != exitOK {
		return code
	}

	rep, err := assert.Tags(pol, pop, git, tv, j, out.logf, root.facts()...)
	if out.err != nil {
		return exitIO
	}

	if err != nil {
		rep = refusal(targetTags, scope.Subject(), err.Error(),
			report.PopulationFromListing(0, "walk incomplete"))

		if _, werr := fmt.Fprintf(stderr, "%v\n", err); werr != nil {
			return exitIO
		}
	}

	return emitReport(rep, jsonOut, stdout, stderr)
}

// assertChains runs the chain-coverage audit (stele#94): the last
// evidence-audit bash's walk, over the history it fetches itself
// (stele#384). The assert policy carries
// the declared exceptions; the verify policy carries where the
// ledger lives and which branches it covers — one declaration, read
// here rather than restated.
func assertChains(args []string, stdout, stderr io.Writer) int {
	var (
		jsonOut               bool
		org, repo, policyPath string
		verifyPolicyPath      string
		debtPath              string
		root                  rootFlags
	)

	flags := flag.NewFlagSet("stele assert chains", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&org, "org", "", "organisation whose chains are audited (this or --repo)")
	flags.StringVar(&repo, "repo", "",
		"owner/name whose chain is audited — the single-repository population (this or --org)")
	flags.StringVar(&policyPath, "policy", "", "path to the committed assert policy (required)")
	flags.StringVar(&verifyPolicyPath, "verify-policy", "",
		"path to the committed verify policy (required: it names the ledger, the branches and the identities)")
	debtFlag(flags, &debtPath)
	root.register(flags)
	flags.BoolVar(&jsonOut, "json", false,
		"emit the verdict as one JSON report document on stdout (progress moves to stderr)")

	if err := flags.Parse(args); err != nil {
		return exitUsage
	}

	usageFail := func(msg string) int {
		if _, err := fmt.Fprintf(stderr, "stele assert chains: %s\n", msg); err != nil {
			return exitIO
		}

		return exitUsage
	}

	switch {
	case org == "" && repo == "":
		return usageFail("--org or --repo is required")
	case org != "" && repo != "":
		return usageFail("--org and --repo are exclusive: one population, named once")
	case repo != "" && !strings.Contains(repo, "/"):
		return usageFail("--repo must be owner/name")
	case policyPath == "":
		return usageFail("--policy is required")
	case verifyPolicyPath == "":
		return usageFail("--verify-policy is required")
	}

	pf, err := os.Open(policyPath) //nolint:gosec // the policy path is operator-supplied by design
	if err != nil {
		return usageFail(err.Error())
	}
	defer pf.Close() //nolint:errcheck // read-only close

	pol, err := assert.LoadPolicy(pf)
	if err != nil {
		return usageFail(err.Error())
	}

	if pol.Chains == nil {
		return usageFail("the policy declares no chains section")
	}

	vpol, notesRef, refs, verr := loadChainAuthority(verifyPolicyPath)
	if verr != nil {
		return usageFail(verr.Error())
	}

	rootJSON, err := root.resolve()
	if err != nil {
		return usageFail(err.Error())
	}

	bv, err := newBundleVerifier(rootJSON)
	if err != nil {
		return usageFail(err.Error())
	}

	out := &latch{w: stdout}
	if jsonOut {
		out = &latch{w: stderr}
	}

	// Each protected branch commits-only and the ledger whole, one
	// fetch per repository (stele#384).
	git := newGitSession(gitfetch.Want{Branches: refs, NotesRef: notesRef}, out.logf)
	if cerr := git.Check(); cerr != nil {
		return usageFail(cerr.Error())
	}
	defer closeSession(git, stderr)

	forge := newForge()
	cv := chainWalker{vpol: vpol, git: git, bv: bv, log: out.logf}
	scope := population.Scope{Org: org, Repo: repo}

	pop, perr := resolvePopulation(scope, forge, pol.Population)
	if perr != nil {
		return refuseToStart(targetChains, scope.Subject(), perr, jsonOut, stdout, stderr)
	}

	j, code := openJournal(debtPathFor(pol, debtPath), targetChains, stderr)
	if code != exitOK {
		return code
	}

	rep, err := assert.Chains(pol, pop, git, cv, notesRef, refs, j, out.logf, root.facts()...)
	if out.err != nil {
		return exitIO
	}

	if err != nil {
		rep = refusal(targetChains, scope.Subject(), err.Error(),
			report.PopulationFromListing(0, "walk incomplete"))

		if _, werr := fmt.Fprintf(stderr, "%v\n", err); werr != nil {
			return exitIO
		}
	}

	return emitReport(rep, jsonOut, stdout, stderr)
}

// loadChainAuthority loads the verify policy and derives what the
// chain audit walks from its source section: the notes ref and one
// fully qualified ref per protected branch.
//
//nolint:gocritic // unnamedResult: the policy, the notes ref, then the branch refs
func loadChainAuthority(path string) (*policy.Policy, string, []string, error) {
	vf, err := os.Open(path) //nolint:gosec // the policy path is operator-supplied by design
	if err != nil {
		return nil, "", nil, fmt.Errorf("verify policy: %w", err)
	}
	defer vf.Close() //nolint:errcheck // read-only close

	vpol, err := policy.Load(vf)
	if err != nil {
		return nil, "", nil, err
	}

	if vpol.Source == nil {
		return nil, "", nil, errors.New("the verify policy declares no source section — the chain audit needs one")
	}

	refs := make([]string, 0, len(vpol.Source.ProtectedBranches))
	for _, b := range vpol.Source.ProtectedBranches {
		refs = append(refs, "refs/heads/"+*b.Name)
	}

	return vpol, *vpol.Source.NotesRef, refs, nil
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
func (c chainWalker) Verify(owner, repo, ref string) (int, error) {
	r, err := c.git.Repo(owner, repo)
	if err != nil {
		return 0, err
	}

	h, err := r.Snapshot(ref)
	if err != nil {
		return 0, err
	}

	verdict, err := verify.Chain(c.vpol, verify.Repository{Owner: owner, Name: repo}, h, c.bv, c.log)
	if err != nil {
		return 0, err
	}

	return verdict.Links(), nil
}

// loadTagVerifier binds the tag audit's trust boundary. Signing
// obligations exist exactly when some epoch is not pending; only
// then is the trusted root required.
//
//nolint:gocritic,ireturn // exit-code result; the walk's own seam type is the point
func loadTagVerifier(pol *assert.Policy, root *rootFlags, stderr io.Writer) (assert.TagVerifier, int) {
	signing := false

	for _, epoch := range pol.Tags.Epochs {
		if epoch != assert.EpochPending {
			signing = true

			break
		}
	}

	if !signing {
		return nil, exitOK
	}

	fail := func(msg string) (assert.TagVerifier, int) {
		if _, err := fmt.Fprintf(stderr, "stele assert tags: %s\n", msg); err != nil {
			return nil, exitIO
		}

		return nil, exitUsage
	}

	rootJSON, err := root.resolve()
	if err != nil {
		return fail(err.Error())
	}

	tv, err := newTagVerifier(rootJSON, *pol.Tags.IdentityPattern, *pol.Issuer)
	if err != nil {
		return fail(err.Error())
	}

	return tv, exitOK
}

// newTagVerifier builds the gitsign verifier over the trust package.
// The proof floor is NOT bound here: it is a per-tag value the walk
// computes from the policy's declared boundary (stele#186).
// Swappable in tests.
//
//nolint:gochecknoglobals // test seam, written only by test setup
var newTagVerifier = func(rootJSON []byte, sanPattern, issuer string) (assert.TagVerifier, error) {
	tr, err := trust.LoadRoot(rootJSON)
	if err != nil {
		return nil, fmt.Errorf("trusted root: %w", err)
	}

	v, err := trust.NewVerifier(tr)
	if err != nil {
		return nil, fmt.Errorf("verifier: %w", err)
	}

	id, err := tagIdentity(sanPattern, issuer)
	if err != nil {
		return nil, err
	}

	return tagTrust{v: v, id: id}, nil
}

// tagTrust adapts trust.VerifyTag to the walk's seam.
type tagTrust struct {
	v  *trust.Verifier
	id trust.TagIdentity
}

func (t tagTrust) Verify(payload, signature []byte, floor string) (assert.TagProof, error) {
	verdict, err := t.v.VerifyTag(payload, signature, t.id, trust.TagFloor(floor))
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
