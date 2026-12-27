// Package emitcmd is the emit verb: argument surface for the emission
// modes. `emit chain` assembles, signs (via cosign — the capability
// boundary stays above this tool) and appends source chain links — or,
// with --no-append, signs and hands the links out for `emit
// chain-append` to verify and push from a job holding no signing
// identity (stele#390); `emit vsa` runs the full release verification
// and renders the build-track VSA predicate the workflow then signs —
// fed by the verdict type, so a predicate cannot exist unearned.
package emitcmd

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/claims"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/cli/releaseinputs"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/proc"
	"github.com/monumental-archive/stele/internal/published"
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

// openEmitGit opens the clone the chain halves work in.
func openEmitGit(
	ctx context.Context, dir, notesRef, remote, token string, author gitrepo.Author,
) (*emitGit, error) {
	r, err := gitrepo.Open(ctx, dir)
	if err != nil {
		return nil, err
	}

	return newEmitGit(r, notesRef, remote, token, author)
}

// cloneEmitGit prepares a scratch tree and fetches exactly the refs the
// run needs: the branch under attestation and the ledger the policy
// names for it.
func cloneEmitGit(
	ctx context.Context, dir, notesRef, remote, token, branch string, author gitrepo.Author,
) (*emitGit, error) {
	r, err := gitrepo.Clone(ctx, dir, remote, token, branch, notesRef)
	if err != nil {
		return nil, err
	}

	return newEmitGit(r, notesRef, remote, token, author)
}

// chainGit is the repository a chain is emitted into. StageNotes puts a
// scratch ledger in the place of the branch's own, so git stores every
// link the signing half writes exactly as it would in the ledger while
// the ledger itself never moves; the release it returns puts the ledger
// back.
type chainGit interface {
	emit.Git
	StageNotes(ctx context.Context) (release func(context.Context) error, err error)
}

// emitGit curries the attested branch's ledger, the network coordinates
// and who writes the notes onto the repository, so the engine only ever
// says add, fetch and push. Constructor: newEmitGit.
type emitGit struct {
	sourcechain.Clone

	// ledger is where notes are written and read back: the branch's own,
	// or the scratch copy StageNotes put in its place.
	ledger        *gitrepo.Ledger
	remote, token string
	author        gitrepo.Author
}

func newEmitGit(r *gitrepo.Repo, notesRef, remote, token string, author gitrepo.Author) (*emitGit, error) {
	ledger, err := r.Ledger(notesRef)
	if err != nil {
		return nil, err
	}

	return &emitGit{Repo: r, ledger: ledger, remote: remote, token: token, author: author}, nil
}

func (g *emitGit) Note(ctx context.Context, rev string) ([]byte, error) {
	return g.ledger.Note(ctx, rev)
}

func (g *emitGit) AddNote(ctx context.Context, rev string, note []byte) error {
	return g.ledger.AddNote(ctx, g.author, rev, note)
}

func (g *emitGit) CommitterIdent(ctx context.Context) error {
	return g.Repo.CommitterIdent(ctx, g.author)
}

func (g *emitGit) FetchNotes(ctx context.Context) error {
	return g.ledger.FetchNotes(ctx, g.remote, g.token)
}

func (g *emitGit) PushNotes(ctx context.Context) error {
	return g.ledger.PushNotes(ctx, g.remote, g.token)
}

func (g *emitGit) DryRunPushNotes(ctx context.Context, rev string) error {
	return g.ledger.DryRunPushNotes(ctx, g.author, g.remote, g.token, rev)
}

// StageNotes implements chainGit: every note from here on is written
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
func (c cosignSigner) Check(ctx context.Context) error {
	if err := runCosign(ctx, exec.CommandContext(ctx, "cosign", "version")); err != nil {
		return fmt.Errorf("cosign is not usable on PATH: %w", err)
	}

	return nil
}

func (c cosignSigner) Sign(ctx context.Context, payload []byte) ([]byte, error) {
	dir, err := os.OpenRoot(c.dir)
	if err != nil {
		return nil, fmt.Errorf("staging the payload: %w", err)
	}

	bundle, err := signIn(ctx, dir, payload)

	return bundle, errors.Join(err, dir.Close())
}

// signIn is Sign inside the signing directory, opened: the payload goes
// in, and the bundle cosign left beside it comes out.
func signIn(ctx context.Context, dir *os.Root, payload []byte) ([]byte, error) {
	const payloadFile, bundleFile = "payload.json", "bundle.json"

	if err := dir.WriteFile(payloadFile, payload, command.OwnerRW); err != nil {
		return nil, fmt.Errorf("staging the payload: %w", err)
	}

	//nolint:gosec // fixed executable, paths this process just built
	cmd := exec.CommandContext(ctx, "cosign", "sign-blob", "--yes",
		"--bundle", filepath.Join(dir.Name(), bundleFile), filepath.Join(dir.Name(), payloadFile))
	if err := runCosign(ctx, cmd); err != nil {
		return nil, fmt.Errorf("cosign sign-blob: %w", err)
	}

	bundle, err := dir.ReadFile(bundleFile)
	if err != nil {
		return nil, fmt.Errorf("reading the signed bundle: %w", err)
	}

	return bundle, nil
}

// runCosign runs one cosign command. What cosign said is said only when
// it fails.
func runCosign(ctx context.Context, cmd *exec.Cmd) error {
	var said bytes.Buffer

	cmd.Stdout, cmd.Stderr = &said, &said

	if err := proc.Run(ctx, cmd); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(said.String()))
	}

	return nil
}

// emitArgs is everything the four modes read, parsed in one place.
type emitArgs struct {
	policy command.PolicyFlag
	root   command.RootFlags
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
	author       gitrepo.Author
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
	sourceVerdictIn string
	sourceEnvelope  []byte
	tags            *assert.TagsPolicy
	issuer          string
	rootJSON        []byte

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

// Command declares `stele emit` over what the binary hands every
// command.
func Command(base *command.Env) *command.Node { return emitCommand(newEmitEnv(base)) }

// emitCommand declares `stele emit <mode>`. The modes with a function
// of their own share none of the chain/vsa flag surface: manifest
// reads the assert vocabulary, enrichment needs no trust root and no
// signer, and a decision needs no root, repository or pin.
func emitCommand(e *emitEnv) *command.Node {
	shared := func(mode, about string) *command.Node {
		return command.Leaf(e, mode, func(ctx context.Context, e *emitEnv, args []string) error {
			return emitMode(ctx, e, mode, args)
		}, about)
	}

	return &command.Node{
		Name: "emit", Noun: command.NounMode, About: `produce and place signed evidence; modes:`,
		Subs: []*command.Node{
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
			command.Leaf(e, emitManifest, emitManifestCmd, `the release evidence manifest — the declared contract a
stranger reads at the tag; every value a stated fact and
every published asset pinned and typed, read back
through the assert reader before it leaves`),
			command.Leaf(e, emitEnrichment, emitEnrichmentCmd, `the build-enrichment predicate the workflow signs:
the names the policy's build.enrichment requires and
permits, each computed from the source the caller
declares — a file of the policy tree or of the released
source, or rows of a TOML table file for the keys the
build consumed (--policy --policy-tree --policy-repo
--machinery-digest --repo --tag --source-revision
[--file --rows --rows-tables --rows-prefix --rows-file
--rows-keys --out])`),
			command.Leaf(e, emitDecision, emitDecisionCmd, `the release decision a commit point signs: every
required proof judged by name, the covered documents
hashed into subject lines, read back through the
verifier's decision reader before it is written`),
		},
	}
}

// emitMode runs one of the modes emitArgs serves.
func emitMode(ctx context.Context, e *emitEnv, mode string, args []string) error {
	ea, err := parseEmitArgs(ctx, e, mode, args)
	if err != nil {
		return err
	}

	return e.Lines(func(out *command.Latch) error { return runEmit(ctx, e, ea, out) })
}

// parseEmitArgs parses flags and loads every file input — all
// refusals land here, before anything signs or writes.
func parseEmitArgs(ctx context.Context, e *emitEnv, mode string, args []string) (*emitArgs, error) {
	ea := &emitArgs{mode: mode}

	fs := flag.NewFlagSet("stele emit "+mode, flag.ContinueOnError)
	ea.policy.Register(fs, " (required)")
	ea.root.Register(fs)
	fs.StringVar(&ea.repo, "repo", "", "owner/repo being attested (required)")

	if mode != emitChainAppend {
		fs.StringVar(&ea.machineryPin, "machinery-digest", "",
			"commit digest the policy tree is pinned at — the VSA's policy.digest (required)")
		fs.StringVar(&ea.policyURI, "policy-uri", "",
			"URI where a stranger reads the policy at that pin (required)")
	}

	switch mode {
	case emitChain:
		registerLedgerFlags(fs, ea)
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
		registerLedgerFlags(fs, ea)
		fs.StringVar(&ea.linksIn, "links", "",
			"directory of signed links from `emit chain --no-append` (required); each is verified before it is "+
				"appended")
	case emitVSA:
		fs.StringVar(&ea.tag, "tag", "", "release tag (required)")
		fs.StringVar(&ea.subjects, "subjects", "", "sha256sum manifest of release subjects (required)")
		fs.StringVar(&ea.sboms, "sboms", "", "sha256sum manifest of the release's SBOM assets (required where"+
			" the policy declares trust.decision, unless --sbom-assets is given; refused where it declares none)")
		fs.StringVar(&ea.inventories, "inventories", "", command.InventoriesUsage)
		fs.StringVar(&ea.signerPin, "signer-digest", "", "commit digest the signer identity is pinned at (required)")
		fs.StringVar(&ea.out, "out", "", "write the predicate here instead of stdout")
		registerSourceVerdictFlags(fs, ea)
		ea.vsaIn.register(fs)
		ea.pin.register(fs)
	case emitSourceVSA:
		registerEmitSourceVSAFlags(fs, ea)
		ea.pin.register(fs)
	}

	if err := e.Parse(fs, args); err != nil {
		return nil, err
	}

	if err := ea.load(ctx, e); err != nil {
		return nil, command.UsageOf(fs.Name(), err)
	}

	return ea, nil
}

// load reads and validates the file-backed inputs.
func (ea *emitArgs) load(ctx context.Context, e *emitEnv) error {
	owner, repo, _ := strings.Cut(ea.repo, "/")
	if owner == "" || repo == "" {
		return errors.New("--repo must be owner/repo")
	}

	ea.coords = verify.Coords{Owner: owner, Repo: repo, Tag: ea.tag}

	if ea.policy.Path == "" {
		return errors.New("--policy is required")
	}

	doc, err := ea.policy.Load()
	if err != nil {
		return err
	}

	ea.p, ea.declared, ea.issuer = doc.Verify(), doc.Assert(), *doc.Issuer

	rootJSON, err := ea.root.Resolve(ctx, e.ResolveTrustedRoot)
	if err != nil {
		return err
	}

	ea.bv, err = e.NewBundleVerifier(rootJSON)
	if err != nil {
		return err
	}

	ea.rootJSON = rootJSON

	switch ea.mode {
	case emitChain:
		return ea.loadChain()
	case emitChainAppend:
		return ea.loadChainAppend()
	case emitSourceVSA:
		return ea.loadSourceVSA()
	default:
		return ea.loadVSA()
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
		"`Name <email>` that authors and commits every note this run writes (required): it lands in a "+
			"permanent ledger, so none is taken from a git config, the environment or the machine")
}

// loadTree refuses the repository flags' contradictions, a policy that
// names no ledger and a run that names no author for it — the same
// rules for both chain halves.
func (ea *emitArgs) loadTree() error {
	switch {
	case ea.p.Source == nil:
		return errors.New("the policy declares no source section — it names the ledger the chain is kept in")
	case ea.clone != "" && ea.gitDir != "":
		return errors.New("--git-dir cannot accompany --clone — the engine materializes its own scratch " +
			"repository, and a caller-named path is the restated preparation --clone exists to remove")
	//mutants:equivalent logical_binary 7 && == a run naming both is refused above
	case ea.clone == "" && ea.gitDir == "":
		return errors.New("--git-dir is required without --clone")
	}

	var err error

	ea.author, err = parseAuthor(ea.committer)

	return err
}

// loadChainAppend reads the append half's links. The directory is
// read whole before anything touches the repository, so a malformed
// hand-off refuses before the ledger is opened.
func (ea *emitArgs) loadChainAppend() error {
	if err := ea.loadTree(); err != nil {
		return err
	}

	if ea.linksIn == "" {
		return errors.New("--links is required")
	}

	links, err := emit.ReadLinks(ea.linksIn)
	if err != nil {
		return fmt.Errorf("--links: %w", err)
	}

	ea.linkFiles = links

	return nil
}

// loadChain reads the chain mode's file inputs.
func (ea *emitArgs) loadChain() error {
	if err := ea.loadTree(); err != nil {
		return err
	}

	switch {
	case ea.noAppend && ea.linksOut == "":
		return errors.New("--no-append needs --out: the signed links must land somewhere the append half reads")
	//mutants:equivalent logical_binary 7 && == --no-append with no --out is refused above
	case !ea.noAppend && ea.linksOut != "":
		return errors.New("--out is the --no-append hand-off; without --no-append the links are appended here")
	}

	if ea.claims == "" {
		return errors.New("--claims is required")
	}

	claimsJSON, err := os.ReadFile(ea.claims)
	if err != nil {
		return fmt.Errorf("reading the claims payload (--claims): %w", err)
	}

	ea.claimsDoc, err = jsonx.DecodeBytes[claims.Payload](claimsJSON)
	if err != nil {
		return fmt.Errorf("claims payload: %w", err)
	}

	return nil
}

// loadVSA reads the vsa mode's manifests.
func (ea *emitArgs) loadVSA() error {
	if ea.subjects == "" {
		return errors.New("--subjects is required")
	}

	var err error

	ea.subjectList, err = command.DigestManifest("the subject manifest (--subjects)", ea.subjects)
	if err != nil {
		return err
	}

	if err := ea.loadDecision(); err != nil {
		return err
	}

	if err := ea.vsaIn.load(ea); err != nil {
		return err
	}

	if ea.gitDir == "" {
		return errors.New("--git-dir is required: the release's provenance must name the commit its tag points at")
	}

	return ea.loadSourceVerdict()
}

// loadDecision reads what the release decision is judged over: its
// candidates, or how the release's assets name them, and its plan. A
// policy that declares no decision has none, and each input is refused.
func (ea *emitArgs) loadDecision() error {
	if ea.p.Trust.Decision == nil {
		return releaseinputs.RefuseUndecided(
			releaseinputs.DecisionInput{Flag: "--sboms", Value: ea.sboms, States: releaseinputs.DecisionCandidates},
			releaseinputs.DecisionInput{
				Flag: "--sbom-assets", Value: ea.vsaIn.sbomSuffix, States: releaseinputs.DecisionCandidates,
			},
			releaseinputs.DecisionInput{Flag: "--inventories", Value: ea.inventories, States: releaseinputs.DecisionPlan},
			releaseinputs.DecisionInput{
				Flag: "--inventory-plan", Value: ea.vsaIn.inventoryPlan, States: releaseinputs.DecisionPlan,
			},
		)
	}

	switch {
	case ea.sboms != "" && ea.vsaIn.sbomSuffix != "":
		return errors.New("--sboms and --sbom-assets are exclusive — the SBOM manifest is stated once")
	case ea.sboms != "":
		sboms, err := command.DigestManifest("the SBOM manifest (--sboms)", ea.sboms)
		if err != nil {
			return err
		}

		ea.sbomList = sboms
	case ea.vsaIn.sbomSuffix == "":
		return errors.New("--sboms is required unless --sbom-assets names the release's own SBOM assets")
	}

	if ea.inventories == "" {
		return nil
	}

	plan, err := os.ReadFile(ea.inventories)
	if err != nil {
		return fmt.Errorf("reading the inventory plan (--inventories): %w", err)
	}

	ea.inventoryList, err = published.ParsePlan(string(plan))

	return err
}

// runEmit runs the selected mode against real dependencies.
func runEmit(ctx context.Context, e *emitEnv, ea *emitArgs, out *command.Latch) error {
	switch ea.mode {
	case emitChain:
		return staged("stele-emit-*", func(workDir string) error { return runEmitChain(ctx, e, ea, workDir, out) })
	case emitChainAppend:
		return staged("stele-emit-*", func(workDir string) error {
			return runEmitChainAppend(ctx, e, ea, workDir, out)
		})
	case emitSourceVSA:
		if err := ea.pin.resolve(ctx, e, ea, out.Logf); err != nil {
			return err
		}

		return staged("stele-source-verdict-*", func(workDir string) error {
			return runEmitSourceVSA(ctx, e, ea, workDir, out)
		})
	default:
		if err := ea.vsaIn.resolve(ctx, e, ea, out.Logf); err != nil {
			return err
		}

		return runEmitVSA(ctx, e, ea, out)
	}
}

// staged runs fn over a scratch directory of its own, which is gone when
// fn ends.
func staged(pattern string, fn func(workDir string) error) error {
	workDir, err := os.MkdirTemp("", pattern)
	if err != nil {
		return fmt.Errorf("emit: staging directory: %w", err)
	}
	defer os.RemoveAll(workDir) //nolint:errcheck // best-effort cleanup of a temp dir

	return fn(workDir)
}

// runEmitChain assembles the engine's dependencies and emits.
func runEmitChain(ctx context.Context, e *emitEnv, ea *emitArgs, workDir string, out *command.Latch) error {
	g, err := emitRepo(ctx, e, ea, workDir)
	if err != nil {
		return err
	}

	in := &emit.ChainInputs{
		Owner:        ea.coords.Owner,
		Repo:         ea.coords.Repo,
		Ref:          ea.ref,
		Rev:          ea.rev,
		Genesis:      ea.genesis,
		WorkflowRef:  e.Getenv("GITHUB_WORKFLOW_REF"),
		ActorLogin:   ea.actor,
		ActorID:      ea.actorID,
		MachineryRef: ea.machineryPin,
		PolicyURI:    ea.policyURI,
		Claims:       ea.claimsDoc,
	}

	if ea.noAppend {
		return signLinks(ctx, e, ea, in, g, workDir, out)
	}

	return emit.Chain(ctx, ea.p, in, g, e.newSigner(workDir), ea.bv, e.Clock, out.Logf)
}

// signLinks is `emit chain --no-append`: the signing half against a
// staged ledger, its stored notes read back out and handed to the
// append half as files.
func signLinks(
	ctx context.Context, e *emitEnv, ea *emitArgs, in *emit.ChainInputs, g chainGit, workDir string, out *command.Latch,
) (err error) {
	release, err := g.StageNotes(ctx)
	if err != nil {
		return err
	}

	defer func() {
		if rerr := release(ctx); err == nil {
			err = rerr
		}
	}()

	revs, err := emit.ChainLinks(ctx, ea.p, in, g, e.newSigner(workDir), ea.bv, e.Clock, out.Logf)
	if err != nil {
		return err
	}

	links := make([]emit.LinkFile, 0, len(revs))

	for _, rev := range revs {
		note, nerr := g.Note(ctx, rev)
		if nerr != nil {
			return fmt.Errorf("emit: reading the staged note for %s: %w", rev, nerr)
		}

		links = append(links, emit.LinkFile{Rev: rev, Note: note})
	}

	if err := command.Interrupted(ctx); err != nil {
		return err
	}

	if err := emit.WriteLinks(ea.linksOut, links); err != nil {
		return fmt.Errorf("--out: %w", err)
	}

	out.Logf("emit: %d signed link(s) written to %s — nothing appended or pushed", len(links), ea.linksOut)

	return nil
}

// runEmitChainAppend is `emit chain-append`: no signer, no workflow
// identity — the links are judged as a stranger would judge them,
// then appended and pushed.
func runEmitChainAppend(ctx context.Context, e *emitEnv, ea *emitArgs, workDir string, out *command.Latch) error {
	g, err := emitRepo(ctx, e, ea, workDir)
	if err != nil {
		return err
	}

	in := &emit.AppendInputs{Owner: ea.coords.Owner, Repo: ea.coords.Repo, Ref: ea.ref, Links: ea.linkFiles}

	return emit.Append(ctx, ea.p, in, g, ea.bv, out.Logf)
}

// runEmitVSA verifies the release in full and renders the verdict
// predicate — written whole or not at all.
func runEmitVSA(ctx context.Context, e *emitEnv, ea *emitArgs, out *command.Latch) error {
	g, err := e.openSourceGit(ctx, ea.gitDir)
	if err != nil {
		return fmt.Errorf("emit: %w", err)
	}

	commit, _, err := sourcechain.FindTag(ctx, g, ea.coords.Tag)
	if err != nil {
		return fmt.Errorf("emit: %w", err)
	}

	pins := verify.Pins{Signer: ea.signerPin, Machinery: ea.machineryPin}

	verdict, err := verify.Release(ctx, ea.p, ea.coords, &verify.Published{
		Commit: commit,
		Contents: verify.Contents{
			Subjects: ea.subjectList, Coverage: ea.declared.Evidence.Coverage(), Origin: verify.OriginGiven,
		},
		SBOMs: verify.SBOMs{Assets: ea.sbomList, Planned: ea.inventoryList},
	}, pins, verify.NewStoreView(e.NewStore(false)), ea.bv, out.Logf)
	if err != nil {
		return err
	}

	// Stated for the orchestration layer: enrichment fetches lockfiles at
	// exactly this revision, and after a passing verdict every provenance
	// names it, so printing it here is the safe hand-off.
	out.Logf("emit: source revision %s", verdict.SourceRevision())

	when := e.Clock().UTC().Truncate(time.Second).Format(time.RFC3339)

	pred, err := verdict.VSAPredicate(ea.p, ea.coords, ea.policyURI, ea.machineryPin, when)
	if err != nil {
		return err
	}

	// The published source verdict, where one is owed, must bind the
	// commit this release was built from — checked before the predicate
	// is written, so a mismatch leaves nothing behind.
	if err := ea.checkPublishedSourceVerdict(ctx, g, out); err != nil {
		return err
	}

	// An interrupted run has no verdict to write.
	if err := command.Interrupted(ctx); err != nil {
		return err
	}

	if ea.out == "" {
		out.Logf("%s", pred)

		return nil
	}

	if err := command.WriteDoc("--out", ea.out, command.OwnerRW, command.Verbatim(append(pred, '\n'))); err != nil {
		return fmt.Errorf("emit: writing the predicate: %w", err)
	}

	out.Logf("emit: vsa predicate for %s@%s written to %s", ea.coords.Slug(), ea.coords.Tag, ea.out)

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
//nolint:ireturn // env chooses the repository
func emitRepo(ctx context.Context, e *emitEnv, ea *emitArgs, workDir string) (chainGit, error) {
	branch, err := ea.p.Source.Branch(ea.ref)
	if err != nil {
		return nil, fmt.Errorf("emit: %w", err)
	}

	if ea.clone == "" {
		return e.openEmitGit(ctx, ea.gitDir, *branch.NotesRef, ea.remote, e.ForgeToken(), ea.author)
	}

	return e.cloneEmitGit(
		ctx, filepath.Join(workDir, "scratch-repo"), *branch.NotesRef, ea.clone, e.ForgeToken(), branch.Ref(),
		ea.author,
	)
}

// parseAuthor reads --committer's `Name <email>`.
func parseAuthor(spec string) (gitrepo.Author, error) {
	identity, closed := strings.CutSuffix(strings.TrimSpace(spec), ">")

	open := strings.LastIndex(identity, "<")
	if !closed || open < 0 {
		return gitrepo.Author{}, fmt.Errorf("--committer %q is not `Name <email>`", spec)
	}

	author := gitrepo.Author{
		Name:  strings.TrimSpace(identity[:open]),
		Email: strings.TrimSpace(identity[open+1:]),
	}

	if author.Name == "" || author.Email == "" {
		return gitrepo.Author{}, fmt.Errorf("--committer %q names no author", spec)
	}

	return author, nil
}
