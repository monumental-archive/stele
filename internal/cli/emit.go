// The emit verb: argument surface for the emission modes. `emit
// chain` assembles, signs (via cosign — the capability boundary stays
// above this tool) and appends source chain links — or, with
// --no-append, signs and hands the links out for `emit chain-append`
// to verify and push from a job holding no signing identity
// (stele#390); `emit vsa` runs
// the full release verification and renders the build-track VSA
// predicate the workflow then signs — fed by the verdict type, so a
// predicate cannot exist unearned.

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/claims"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/verify"
)

// The modes that share emit's policy-and-pin argument surface
// (emitArgs); every other mode is named beside its own.
const (
	emitChain       = "chain"
	emitChainAppend = "chain-append"
	emitVSA         = "vsa"
	emitSourceVSA   = "source-vsa"
)

// ownerRW is the mode for files this process stages for itself.
const ownerRW = 0o600

// The emit-side effect seams, swapped only by tests — the same
// pattern as the verify seams above.
//
//nolint:gochecknoglobals // test seams, written only by test setup
var (
	newSigner = func(workDir string) emit.Signer {
		return cosignSigner{dir: workDir}
	}

	openEmitGit = func(dir, notesRef, remote, token string) (emit.Git, error) {
		r, err := gitrepo.Open(context.TODO(), dir)
		if err != nil {
			return nil, err
		}

		return newEmitGit(r, notesRef, remote, token)
	}

	// cloneEmitGit prepares a scratch tree and fetches exactly the refs
	// the run needs — the branch under attestation and the ledger the
	// POLICY names for it. Separate seam from openEmitGit because it is the
	// one that networks, and a run that does not ask for it does not.
	cloneEmitGit = func(dir, notesRef, remote, token, branch, name, email string) (emit.Git, error) {
		r, err := gitrepo.Clone(context.TODO(), dir, remote, token, name, email, branch, notesRef)
		if err != nil {
			return nil, err
		}

		return newEmitGit(r, notesRef, remote, token)
	}

	emitNow = time.Now
)

// emitGit curries the attested branch's ledger and the network
// coordinates onto the repository, so the engine only ever says fetch
// and push. Constructor: newEmitGit.
type emitGit struct {
	walkRepo

	// ledger is where notes are written and read back: the branch's own,
	// or the scratch copy StageNotes put in its place.
	ledger        *gitrepo.Ledger
	remote, token string
}

func newEmitGit(r *gitrepo.Repo, notesRef, remote, token string) (*emitGit, error) {
	ledger, err := r.Ledger(notesRef)
	if err != nil {
		return nil, err
	}

	return &emitGit{Repo: r, ledger: ledger, remote: remote, token: token}, nil
}

func (g *emitGit) Note(ctx context.Context, rev string) ([]byte, error) {
	return g.ledger.Note(ctx, rev)
}

func (g *emitGit) AddNote(ctx context.Context, rev string, note []byte) error {
	return g.ledger.AddNote(ctx, rev, note)
}

func (g *emitGit) FetchNotes(ctx context.Context) error {
	return g.ledger.FetchNotes(ctx, g.remote, g.token)
}

func (g *emitGit) PushNotes(ctx context.Context) error {
	return g.ledger.PushNotes(ctx, g.remote, g.token)
}

func (g *emitGit) DryRunPushNotes(ctx context.Context, rev string) error {
	return g.ledger.DryRunPushNotes(ctx, g.remote, g.token, rev)
}

// StageNotes implements notesStager: every note from here on is written
// to a scratch copy of the ledger, until the returned release puts the
// ledger back and discards the copy.
func (g *emitGit) StageNotes(ctx context.Context) (func(context.Context) error, error) {
	ledger := g.ledger

	staged, err := ledger.Stage(ctx)
	if err != nil {
		return nil, err
	}

	g.ledger = staged.Ledger

	return func(ctx context.Context) error {
		g.ledger = ledger

		return staged.Discard(ctx)
	}, nil
}

// cosignSigner signs by exec'ing cosign sign-blob: the signature and
// its certificate come from the ambient workflow identity, which is
// exactly the point — this binary has no identity of its own.
type cosignSigner struct {
	dir string
}

// Check proves cosign is present and executable — the preflight's
// tooling half, refused by name instead of dying mid-append.
func (c cosignSigner) Check() error {
	//nolint:noctx // local probe, no cancellation surface
	if out, err := exec.Command("cosign", "version").CombinedOutput(); err != nil {
		return fmt.Errorf("cosign is not usable on PATH: %w: %s", err, strings.TrimSpace(string(out)))
	}

	return nil
}

func (c cosignSigner) Sign(payload []byte) ([]byte, error) {
	payloadPath := filepath.Join(c.dir, "payload.json")
	bundlePath := filepath.Join(c.dir, "bundle.json")

	if err := os.WriteFile(payloadPath, payload, ownerRW); err != nil {
		return nil, fmt.Errorf("staging the payload: %w", err)
	}

	//nolint:gosec,noctx // fixed executable, paths this process just built
	cmd := exec.Command("cosign", "sign-blob", "--yes", "--bundle", bundlePath, payloadPath)

	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("cosign sign-blob: %w: %s", err, strings.TrimSpace(string(out)))
	}

	bundle, err := os.ReadFile(bundlePath) //nolint:gosec // G304: a path this process just built in its own temp dir
	if err != nil {
		return nil, fmt.Errorf("reading the signed bundle: %w", err)
	}

	return bundle, nil
}

// emitArgs is everything the four modes read, parsed in one place.
type emitArgs struct {
	policy policyFlag
	root   rootFlags
	repo   string
	mode   string

	// chain
	gitDir       string
	ref          string
	rev          string
	claims       string
	actor        string
	actorID      string
	remote       string
	clone        string
	committer    string
	genesis      bool
	policyURI    string
	machineryPin string
	noAppend     bool
	linksOut     string

	// chain-append
	linksIn   string
	linkFiles []emit.LinkFile

	// vsa
	tag         string
	subjects    string
	sboms       string
	inventories string
	signerPin   string
	out         string
	vsaIn       vsaInputs
	pin         policyPin

	// vsa and source-vsa: the source verdict (stele#391, stele#468),
	// owed when the policy declares it
	machineryVersion string
	sourceVerdictIn  string
	sourceEnvelope   []byte
	tags             *assert.TagsPolicy
	issuer           string
	rootJSON         []byte

	// The document's sections: p is what the engines judge by,
	// declared what a release owes.
	p             *policy.Policy
	declared      *assert.Policy
	coords        verify.Coords
	subjectList   []verify.Subject
	sbomList      []verify.Subject
	inventoryList []verify.Subject
	bv            verify.BundleVerifier
	claimsDoc     *claims.Payload
}

// emitCommand declares `stele emit <mode>`. The modes with a function
// of their own share none of the chain/vsa flag surface: manifest
// reads the assert vocabulary, enrichment needs no trust root and no
// signer, and a decision needs no root, repository or pin.
func emitCommand() *command {
	shared := func(mode, about string) *command {
		return &command{name: mode, about: about, run: func(args []string, stdout, stderr io.Writer) int {
			return emitMode(mode, args, stdout, stderr)
		}}
	}

	return &command{
		name: verbEmit, noun: nounMode, about: `produce and place signed evidence; modes:`,
		subs: []*command{
			shared(emitChain, `source chain links for the pushed revision and any
holes earlier lapses left, signed via cosign, appended
to the notes ledger with a compare-and-swap push; with
--no-append it signs and writes the links out, and
never touches the ledger`),
			shared(emitChainAppend, `append links chain --no-append wrote, holding no
signing identity: each verified as verify would, its
predecessor proven the ledger's tip, then pushed; a
rejected push refuses (re-run the signing job)`),
			shared(emitVSA, `run release verification in full and render the
build-track VSA predicate the workflow signs; when the
policy owes a source verdict, the published one must bind the commit the release was built from`),
			shared(emitSourceVSA, `the release tag's source verdict: the tag proven, the
link at its target, signed and self-proved — reading no
release, so it runs before one exists`),
			{name: emitManifest, run: emitManifestCmd, about: `the release evidence manifest — the declared contract a
stranger reads at the tag; every value a stated fact and
every published asset pinned and typed, read back
through the assert reader before it leaves`},
			{name: emitEnrichment, run: emitEnrichmentCmd, about: `the build-enrichment predicate the workflow signs:
the names the policy's build.enrichment requires and
permits, each computed from the source the caller
declares — a file of the policy tree or of the released
source, or rows of a TOML table file for the keys the
build consumed (--policy --policy-tree --policy-repo
--machinery-digest --repo --tag --source-revision
[--file --rows --rows-tables --rows-prefix --rows-file
--rows-keys --out])`},
			{name: emitDecision, run: emitDecisionCmd, about: `the release decision a commit point signs: every
required proof judged by name, the covered documents
hashed into subject lines, read back through the
verifier's decision reader before it is written`},
		},
	}
}

// emitMode runs one of the modes emitArgs serves.
func emitMode(mode string, args []string, stdout, stderr io.Writer) int {
	ea, code := parseEmitArgs(mode, args, stderr)
	if code != exitOK {
		return code
	}

	out := &latch{w: stdout}

	err := runEmit(ea, out)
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

// parseEmitArgs parses flags and loads every file input — all
// refusals land here, before anything signs or writes.
//
//nolint:gocritic // unnamedResult: the int is an exit code, cli.Run's established vocabulary
func parseEmitArgs(mode string, args []string, stderr io.Writer) (*emitArgs, int) {
	ea := &emitArgs{mode: mode}

	fs := flag.NewFlagSet("stele emit "+mode, flag.ContinueOnError)
	fs.SetOutput(stderr)
	ea.policy.register(fs, " (required)")
	ea.root.register(fs)
	fs.StringVar(&ea.repo, "repo", "", "owner/repo being attested (required)")

	if mode != emitChainAppend {
		fs.StringVar(&ea.machineryPin, "machinery-digest", "",
			"commit digest the policy tree is pinned at — the VSA's policy.digest (required)")
		fs.StringVar(&ea.policyURI, "policy-uri", "",
			"URI where a stranger reads the policy at that pin (required)")
	}

	if mode == emitChain || mode == emitChainAppend {
		registerLedgerFlags(fs, ea)
	}

	switch mode {
	case emitChain:
		fs.StringVar(&ea.rev, "rev", "", "the pushed revision (required)")
		fs.StringVar(&ea.claims, "claims", "", "path to the claims stage's payload JSON (required)")
		fs.StringVar(&ea.actor, "actor", "", "login of the actor who triggered the run (required)")
		fs.StringVar(&ea.actorID, "actor-id", "", "id of the actor who triggered the run (required)")
		fs.BoolVar(&ea.genesis, "genesis", false,
			"found the chain: refused when any link already exists on the walked history")
		fs.BoolVar(&ea.noAppend, "no-append", false,
			"sign and self-verify, write the links to --out and stop: nothing is written to the ledger or "+
				"pushed, and no push grant is needed; `emit chain-append` appends them")
		fs.StringVar(&ea.linksOut, "out", "", "with --no-append: the directory the signed links are written to")
	case emitChainAppend:
		fs.StringVar(&ea.linksIn, "links", "",
			"directory of signed links from `emit chain --no-append` (required); each is verified before it is "+
				"appended")
	case emitVSA:
		fs.StringVar(&ea.tag, "tag", "", "release tag (required)")
		fs.StringVar(&ea.subjects, "subjects", "", "sha256sum manifest of release subjects (required)")
		fs.StringVar(&ea.sboms, "sboms", "", "sha256sum manifest of the release's SBOM assets (required)")
		fs.StringVar(&ea.inventories, "inventories", "", inventoriesUsage)
		fs.StringVar(&ea.signerPin, "signer-digest", "", "commit digest the signer identity is pinned at (required)")
		fs.StringVar(&ea.out, "out", "", "write the predicate here instead of stdout")
		registerSourceVerdictFlags(fs, ea)
		ea.vsaIn.register(fs)
		ea.pin.register(fs)
	case emitSourceVSA:
		registerEmitSourceVSAFlags(fs, ea)
		ea.pin.register(fs)
	}

	if err := fs.Parse(args); err != nil {
		return nil, exitUsage
	}

	if code := ea.load(stderr); code != exitOK {
		return nil, code
	}

	return ea, exitOK
}

// load reads and validates the file-backed inputs.
func (ea *emitArgs) load(stderr io.Writer) int {
	fail := func(err error) int {
		if _, werr := fmt.Fprintf(stderr, "stele emit %s: %v\n", ea.mode, err); werr != nil {
			return exitIO
		}

		return exitUsage
	}

	owner, repo, ok := strings.Cut(ea.repo, "/")
	if !ok || owner == "" || repo == "" {
		return fail(errors.New("--repo must be owner/repo"))
	}

	ea.coords = verify.Coords{Owner: owner, Repo: repo, Tag: ea.tag}

	if ea.policy.path == "" {
		return fail(errors.New("--policy is required"))
	}

	doc, err := ea.policy.load()
	if err != nil {
		return fail(err)
	}

	ea.p, ea.declared, ea.issuer = doc.Verify(), doc.Assert(), *doc.Issuer

	rootJSON, err := ea.root.resolve()
	if err != nil {
		return fail(err)
	}

	ea.bv, err = newBundleVerifier(rootJSON)
	if err != nil {
		return fail(err)
	}

	ea.rootJSON = rootJSON

	switch ea.mode {
	case emitChain:
		return ea.loadChain(fail)
	case emitChainAppend:
		return ea.loadChainAppend(fail)
	case emitSourceVSA:
		return ea.loadSourceVSA(fail)
	default:
		return ea.loadVSA(fail)
	}
}

// registerLedgerFlags registers the flags both chain halves share:
// where the repository is and how the ledger reaches its remote.
func registerLedgerFlags(fs *flag.FlagSet, ea *emitArgs) {
	fs.StringVar(&ea.gitDir, "git-dir", "",
		"local clone with the branch and its notes ref fetched (required without --clone; refused with it)")
	fs.StringVar(&ea.ref, "ref", "refs/heads/main", "fully qualified protected branch ref")
	fs.StringVar(&ea.remote, "remote", "origin", "remote the branch's notes ref is fetched from and pushed to")
	fs.StringVar(&ea.clone, "clone", "",
		"clone URL: the engine materializes its own scratch repository and fetches the branch under "+
			"attestation and the ledger this policy names for it. Omitted, --git-dir must already exist and "+
			"nothing networks before the push")
	fs.StringVar(&ea.committer, "committer", "",
		"name <email> every note this run writes is authored by; required with --clone, since a scratch "+
			"tree has no identity to inherit and the author lands in a permanent ledger")
}

// loadTree refuses the repository flags' contradictions, and a policy
// that names no ledger — the same rules for both chain halves.
func (ea *emitArgs) loadTree() error {
	switch {
	case ea.p.Source == nil:
		return errors.New("the policy declares no source section — it names the ledger the chain is kept in")
	case ea.clone != "" && ea.gitDir != "":
		return errors.New("--git-dir cannot accompany --clone — the engine materializes its own scratch " +
			"repository, and a caller-named path is the restated preparation --clone exists to remove")
	case ea.clone == "" && ea.gitDir == "":
		return errors.New("--git-dir is required without --clone")
	}

	return nil
}

// loadChainAppend reads the append half's links. The directory is
// read whole before anything touches the repository, so a malformed
// hand-off refuses before the ledger is opened.
func (ea *emitArgs) loadChainAppend(fail func(error) int) int {
	if err := ea.loadTree(); err != nil {
		return fail(err)
	}

	if ea.linksIn == "" {
		return fail(errors.New("--links is required"))
	}

	links, err := emit.ReadLinks(ea.linksIn)
	if err != nil {
		return fail(err)
	}

	ea.linkFiles = links

	return exitOK
}

// loadChain reads the chain mode's file inputs.
func (ea *emitArgs) loadChain(fail func(error) int) int {
	if err := ea.loadTree(); err != nil {
		return fail(err)
	}

	switch {
	case ea.noAppend && ea.linksOut == "":
		return fail(errors.New("--no-append needs --out: the signed links must land somewhere the append half reads"))
	case !ea.noAppend && ea.linksOut != "":
		return fail(errors.New("--out is the --no-append hand-off; without --no-append the links are appended here"))
	}

	if ea.claims == "" {
		return fail(errors.New("--claims is required"))
	}

	claimsJSON, err := os.ReadFile(ea.claims)
	if err != nil {
		return fail(err)
	}

	ea.claimsDoc, err = jsonx.DecodeBytes[claims.Payload](claimsJSON)
	if err != nil {
		return fail(fmt.Errorf("claims payload: %w", err))
	}

	return exitOK
}

// loadVSA reads the vsa mode's manifests.
func (ea *emitArgs) loadVSA(fail func(error) int) int {
	if ea.subjects == "" {
		return fail(errors.New("--subjects is required"))
	}

	manifest, err := os.ReadFile(ea.subjects)
	if err != nil {
		return fail(err)
	}

	ea.subjectList, err = parseManifest(string(manifest))
	if err != nil {
		return fail(err)
	}

	switch {
	case ea.sboms != "" && ea.vsaIn.sbomSuffix != "":
		return fail(errors.New("--sboms and --sbom-assets are exclusive — the SBOM manifest is stated once"))
	case ea.sboms == "" && ea.vsaIn.sbomSuffix == "":
		return fail(errors.New(sbomsRequired))
	case ea.sboms != "":
		manifest, err = os.ReadFile(ea.sboms)
		if err != nil {
			return fail(err)
		}

		ea.sbomList, err = parseManifest(string(manifest))
		if err != nil {
			return fail(err)
		}
	}

	if ea.inventories != "" {
		manifest, err = os.ReadFile(ea.inventories)
		if err != nil {
			return fail(err)
		}

		ea.inventoryList, err = parsePlan(string(manifest))
		if err != nil {
			return fail(err)
		}
	}

	if err := ea.vsaIn.load(ea); err != nil {
		return fail(err)
	}

	return ea.loadSourceVerdict(fail)
}

// runEmit runs the selected mode against real dependencies.
func runEmit(ea *emitArgs, out *latch) error {
	switch ea.mode {
	case emitChain:
		return runEmitChain(ea, out)
	case emitChainAppend:
		return runEmitChainAppend(ea, out)
	case emitSourceVSA:
		if err := ea.pin.resolve(ea, out.logf); err != nil {
			return err
		}

		return runEmitSourceVSA(ea, out)
	default:
		if err := ea.vsaIn.resolve(ea, out.logf); err != nil {
			return err
		}

		return runEmitVSA(ea, out)
	}
}

// emitToken is the credential the ledger's fetch and push carry.
func emitToken() string {
	if token := os.Getenv("GITHUB_TOKEN"); token != "" {
		return token
	}

	return os.Getenv("GH_TOKEN")
}

// runEmitChain assembles the engine's dependencies and emits.
func runEmitChain(ea *emitArgs, out *latch) error {
	token := emitToken()

	workDir, err := os.MkdirTemp("", "stele-emit-*")
	if err != nil {
		return fmt.Errorf("emit: staging directory: %w", err)
	}
	defer os.RemoveAll(workDir) //nolint:errcheck // best-effort cleanup of a temp dir

	g, err := emitRepo(ea, token, workDir)
	if err != nil {
		return err
	}

	in := &emit.ChainInputs{
		Owner:        ea.coords.Owner,
		Repo:         ea.coords.Repo,
		Ref:          ea.ref,
		Rev:          ea.rev,
		Genesis:      ea.genesis,
		WorkflowRef:  os.Getenv("GITHUB_WORKFLOW_REF"),
		ActorLogin:   ea.actor,
		ActorID:      ea.actorID,
		MachineryRef: ea.machineryPin,
		PolicyURI:    ea.policyURI,
		Claims:       ea.claimsDoc,
	}

	if ea.noAppend {
		return signLinks(ea, in, g, workDir, out)
	}

	return emit.Chain(context.TODO(), ea.p, in, g, newSigner(workDir), ea.bv, emitNow, out.logf)
}

// notesStager is the repository surface the signing half alone needs:
// a scratch ledger to write into, so git stores every link exactly as
// it would in the ledger while the ledger itself never moves.
type notesStager interface {
	StageNotes(ctx context.Context) (func(context.Context) error, error)
}

// signLinks is `emit chain --no-append`: the signing half against a
// staged ledger, its stored notes read back out and handed to the
// append half as files.
func signLinks(ea *emitArgs, in *emit.ChainInputs, g emit.Git, workDir string, out *latch) (err error) {
	st, ok := g.(notesStager)
	if !ok {
		return errors.New("emit: this repository cannot stage a ledger — --no-append has nowhere to sign against")
	}

	release, err := st.StageNotes(context.TODO())
	if err != nil {
		return err
	}

	defer func() {
		if rerr := release(context.TODO()); rerr != nil && err == nil {
			err = rerr
		}
	}()

	revs, err := emit.ChainLinks(context.TODO(), ea.p, in, g, newSigner(workDir), ea.bv, emitNow, out.logf)
	if err != nil {
		return err
	}

	links := make([]emit.LinkFile, 0, len(revs))

	for _, rev := range revs {
		note, nerr := g.Note(context.TODO(), rev)
		if nerr != nil {
			return fmt.Errorf("emit: reading the staged note for %s: %w", rev, nerr)
		}

		links = append(links, emit.LinkFile{Rev: rev, Note: note})
	}

	if err := emit.WriteLinks(ea.linksOut, links); err != nil {
		return err
	}

	out.logf("emit: %d signed link(s) written to %s — nothing appended or pushed", len(links), ea.linksOut)

	return nil
}

// runEmitChainAppend is `emit chain-append`: no signer, no workflow
// identity — the links are judged as a stranger would judge them,
// then appended and pushed.
func runEmitChainAppend(ea *emitArgs, out *latch) error {
	token := emitToken()

	workDir, err := os.MkdirTemp("", "stele-emit-*")
	if err != nil {
		return fmt.Errorf("emit: staging directory: %w", err)
	}
	defer os.RemoveAll(workDir) //nolint:errcheck // best-effort cleanup of a temp dir

	g, err := emitRepo(ea, token, workDir)
	if err != nil {
		return err
	}

	in := &emit.AppendInputs{Owner: ea.coords.Owner, Repo: ea.coords.Repo, Ref: ea.ref, Links: ea.linkFiles}

	return emit.Append(context.TODO(), ea.p, in, g, ea.bv, out.logf)
}

// runEmitVSA verifies the release in full and renders the verdict
// predicate — written whole or not at all.
func runEmitVSA(ea *emitArgs, out *latch) error {
	pins := verify.Pins{Signer: ea.signerPin, Machinery: ea.machineryPin}

	sboms := verify.SBOMs{Assets: ea.sbomList, Planned: ea.inventoryList}

	verdict, err := verify.Release(
		context.TODO(), ea.p, ea.coords, ea.subjectList, sboms, pins, verify.NewStoreView(newStore(false)), ea.bv, out.logf,
	)
	if err != nil {
		return err
	}

	// The fold's single answer, stated for the orchestration layer:
	// enrichment fetches lockfiles at exactly this revision, and after
	// a passing verdict there is exactly one (the fold refused any
	// disagreement), so printing it here is the safe hand-off.
	out.logf("emit: source revision %s", verdict.SourceRevision())

	when := emitNow().UTC().Truncate(time.Second).Format(time.RFC3339)

	pred, err := verdict.VSAPredicate(ea.p, ea.coords, ea.policyURI, ea.machineryPin, when)
	if err != nil {
		return err
	}

	// The published source verdict, where one is owed, must bind the
	// commit this release was built from — checked before the predicate
	// is written, so a mismatch leaves nothing behind.
	if err := ea.checkPublishedSourceVerdict(verdict.SourceRevision(), out); err != nil {
		return err
	}

	if ea.out == "" {
		out.logf("%s", pred)

		return nil
	}

	if err := os.WriteFile(ea.out, append(pred, '\n'), ownerRW); err != nil {
		return fmt.Errorf("emit: writing the predicate: %w", err)
	}

	out.logf("emit: vsa predicate for %s@%s written to %s", ea.coords.Slug(), ea.coords.Tag, ea.out)

	return nil
}

// emitRepo opens the tree, preparing it first when the caller asked
// for a clone.
//
// The refs a clone fetches come from the policy this run already
// loaded, which is the point of moving the preparation in: the caller
// used to restate the ledger's ref in a fetch refspec, so a policy
// that named a different one left the emitter looking for a ledger
// nobody brought down — and founding a new chain rather than
// extending one.
//
// The scratch location under --clone is engine-owned: a directory
// inside this run's staging temp, never a caller-named path — the
// missing-directory class that took source-attest down org-wide is
// unrepresentable when no caller supplies a path at all.
//
//nolint:ireturn // the git seam is the point
func emitRepo(ea *emitArgs, token, workDir string) (emit.Git, error) {
	branch, err := ea.p.Source.Branch(ea.ref)
	if err != nil {
		return nil, fmt.Errorf("emit: %w", err)
	}

	if ea.clone == "" {
		return openEmitGit(ea.gitDir, *branch.NotesRef, ea.remote, token)
	}

	name, email, err := splitCommitter(ea.committer)
	if err != nil {
		return nil, err
	}

	return cloneEmitGit(
		filepath.Join(workDir, "scratch-repo"), *branch.NotesRef, ea.clone, token, branch.Ref(), name, email,
	)
}

// splitCommitter reads a `Name <email>` identity, returning the name,
// the address, and any refusal.
//
//nolint:gocritic // unnamedResult: named results are refused by nonamedreturns
func splitCommitter(spec string) (string, string, error) {
	open := strings.LastIndex(spec, "<")
	if open < 0 || !strings.HasSuffix(strings.TrimSpace(spec), ">") {
		return "", "", fmt.Errorf("emit: --committer %q is not `Name <email>`", spec)
	}

	name := strings.TrimSpace(spec[:open])
	email := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(spec)[open+1:], ">"))

	if name == "" || email == "" {
		return "", "", fmt.Errorf("emit: --committer %q names no author", spec)
	}

	return name, email, nil
}
