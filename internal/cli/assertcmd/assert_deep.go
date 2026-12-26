// The full-depth wiring: the walk's DeepVerifier seam filled with the
// real verify engine, reading the store through the view the walk
// hands it — so a snapshot replay re-verifies the exact bytes the
// capture run saw, and the single-engine law holds (assert judges
// through the code path a stranger runs, never a private copy).

package assertcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/placeholder"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/verify"
)

// engineFullDepth builds the full-depth options from the policy's trust
// identities.
func engineFullDepth(
	vp *policy.Policy, tags assert.TagResolver, bv verify.BundleVerifier, history sourcechain.Histories,
) (*assert.FullDepth, error) {
	ev := &engineVerifier{
		vp:      vp,
		bv:      bv,
		history: history,
	}

	// The verdict obligation is declared, not assumed (#82): an empty
	// verifier workflow tells the walk to skip the deep verdict half,
	// logged per release.
	var verifierWorkflow placeholder.Repository
	if vp.Trust.Verdict != nil {
		verifierWorkflow = *vp.Trust.Verdict.VerifierWorkflow
	}

	return assert.NewFullDepth(ev, tags, verifierWorkflow, *vp.Trust.Provenance.SignerWorkflow)
}

// openFullDepth builds the full-depth options with the session release
// pins resolve through: a release tag becomes its commit through git,
// by the same resolution the tag audit reads (stele#384) — each
// repository's tags at depth one, a tag and the commit it names and
// nothing behind them. The caller closes every session it opened,
// through the returned func, when the walk ends.
//
// A walk that owes source verdicts (stele#391) gets a second session,
// for the history a verdict is read against: the protected branches
// whole (commits-only), the ledger and the tags. Fetched only on a
// repository's first source-verdict read, and only for that walk.
func openFullDepth(
	ctx context.Context, e *assertEnv, vp *policy.Policy, rootJSON []byte, owesSource bool, log func(string, ...any),
) (*assert.FullDepth, func(io.Writer), error) {
	pins := e.NewGitSession(gitfetch.Want{Tags: true, Shallow: true}, log)
	if err := pins.Check(ctx); err != nil {
		return nil, nil, err
	}

	fd, history, err := loadFullDepth(e, vp, rootJSON, pins, owesSource, log)
	if err != nil {
		return nil, nil, err
	}

	closeAll := func(stderr io.Writer) {
		command.CloseSession(pins, stderr)

		if history != nil {
			command.CloseSession(history, stderr)
		}
	}

	return fd, closeAll, nil
}

// loadFullDepth builds the full-depth options over the trust identities
// — every failure here is a usage refusal at the call site.
// The trusted-root document arrives already resolved: the caller
// resolves once for the whole run, so the deep half and the store
// halves cannot end up holding different trust material. When the
// walk owes source verdicts it also returns the history session they
// are read against, built from the protected branches the policy's
// source section declares; nil otherwise.
func loadFullDepth(
	e *assertEnv, vp *policy.Policy, rootJSON []byte, tags assert.TagResolver,
	owesSource bool, log func(string, ...any),
) (*assert.FullDepth, *gitfetch.Session, error) {
	if owesSource && vp.Source == nil {
		return nil, nil, errors.New("the policy owes source verdicts but declares no source section — " +
			"the history they are read against is undeclared")
	}

	bv, err := e.NewBundleVerifier(rootJSON)
	if err != nil {
		return nil, nil, err
	}

	// Left nil when the walk owes none: engineVerifier refuses a read
	// it was handed no history for.
	var (
		history *gitfetch.Session
		served  sourcechain.Histories
	)

	if owesSource {
		history = e.NewGitSession(gitfetch.Want{
			Branches: protectedRefs(vp.Source), NotesRefs: ledgerRefs(vp.Source), Tags: true,
		}, log)
		served = newSessionHistories(history, vp, bv)
	}

	fd, err := e.newDeepVerifier(vp, tags, bv, served)
	if err != nil {
		return nil, nil, err
	}

	return fd, history, nil
}

// evidenceLegs is the evidence section as the walk's optional legs are
// read from it. A policy that declares no section declares none of
// them, which is what an empty section says.
func evidenceLegs(pol *assert.Policy) *assert.EvidencePolicy {
	if pol.Evidence == nil {
		return &assert.EvidencePolicy{}
	}

	return pol.Evidence
}

// storeHalvesDeclared reports whether this policy gives the walk a
// cryptographic half at all. One predicate, read by the caller that
// resolves the trusted root and by the builder that consumes it, so
// the two cannot disagree about whether this run owes a root. An
// upstream entry is no half: only `stele verify base` reads it, and it
// judges unsigned provenance.
func storeHalvesDeclared(pol *assert.Policy) bool {
	legs := evidenceLegs(pol)
	b := legs.BaseImages

	return legs.Continuous != nil || b != nil && len(b.Scopes) > 0
}

// basePins are the --base-pins overrides: one committed file per
// named pin-file scope. Repeatable and scope-named because the policy
// may declare several pin-file scopes (stele#247), and a single
// global path could not say which of them it replaced.
type basePins map[string]string

// add reads one <scope>=<path>. The path is cut off at the leftmost `=`,
// so a path may carry one; a scope name may not, which is the price
// of a delimiter and is paid where the adopter chooses the name.
func (b basePins) add(v string) error {
	scope, path, _ := strings.Cut(v, "=")

	scope, path = strings.TrimSpace(scope), strings.TrimSpace(path)
	if scope == "" || path == "" {
		return fmt.Errorf("--base-pins %q is not <scope>=<path>", v)
	}

	if _, dup := b[scope]; dup {
		return fmt.Errorf("--base-pins names scope %q twice — one scope has one pin file", scope)
	}

	b[scope] = path

	return nil
}

// storeInputs is what the store halves of the walk need.
type storeInputs struct {
	// attestor proves store-resident attestations; nil where the policy
	// declares no half that reads one.
	attestor assert.Attestor
	// pinFiles is each pin-file scope's committed file, by scope.
	pinFiles map[string][]byte
}

// loadStoreInputs builds what the store halves need: the attestor
// over the trust boundary, and each pin-file scope's committed file. A
// declared pin file absent from the checkout is a usage refusal: the
// far likelier cause is the wrong working directory, and proceeding
// would judge nothing while looking green.
func loadStoreInputs(
	e *assertEnv, pol *assert.Policy, forge gh.Forge, rootJSON []byte, overrides basePins,
) (*storeInputs, error) {
	in := &storeInputs{}

	if storeHalvesDeclared(pol) {
		bv, err := e.NewBundleVerifier(rootJSON)
		if err != nil {
			return nil, err
		}

		in.attestor = e.NewAttestor(forge, bv, *pol.Issuer)
	}

	scopes := pinFileScopes(pol)

	// An override naming a scope that takes no pin file is a typo the
	// caller must see: silently ignoring it would read as an override
	// that took effect.
	for _, name := range slices.Sorted(maps.Keys(overrides)) {
		if !slices.ContainsFunc(scopes, func(s *assert.BaseImageScope) bool { return *s.Name == name }) {
			return nil, fmt.Errorf(
				"--base-pins names scope %q, which this policy declares no pin-file scope for", name,
			)
		}
	}

	var err error
	if in.pinFiles, err = readPinFiles(scopes, overrides); err != nil {
		return nil, err
	}

	return in, nil
}

// pinFileScopes is the declared scopes whose mechanism reads a
// committed file — the only ones the caller must supply anything for.
func pinFileScopes(pol *assert.Policy) []*assert.BaseImageScope {
	var out []*assert.BaseImageScope

	bases := evidenceLegs(pol).BaseImages
	if bases == nil {
		return out
	}

	for i := range bases.Scopes {
		//mutants:equivalent conditional_binary 29 == <= every other mechanism sorts after it
		if s := &bases.Scopes[i]; *s.Mechanism == assert.MechanismPinFile {
			out = append(out, s)
		}
	}

	return out
}

// readPinFiles reads one file per pin-file scope, honouring any
// override, keyed by the scope that declared it.
func readPinFiles(scopes []*assert.BaseImageScope, overrides basePins) (map[string][]byte, error) {
	pinFiles := map[string][]byte{}

	for _, s := range scopes {
		pinPath := *s.PinFile
		if override, ok := overrides[*s.Name]; ok {
			pinPath = override
		}

		content, perr := os.ReadFile(pinPath) //nolint:gosec // G304: the operator named this file
		switch {
		case errors.Is(perr, fs.ErrNotExist):
			return nil, fmt.Errorf(
				"the policy declares baseImages scope %q but %s is absent from this checkout"+
					" — pass --base-pins %s=<path> to supply it from elsewhere", *s.Name, pinPath, *s.Name,
			)
		case perr != nil:
			return nil, fmt.Errorf("reading scope %s's pin file (--base-pins, or the policy's pinFile): %w", *s.Name, perr)
		default:
			pinFiles[*s.Name] = content
		}
	}

	return pinFiles, nil
}

// engineVerifier implements assert.DeepVerifier over the verify
// engine.
type engineVerifier struct {
	vp *policy.Policy
	bv verify.BundleVerifier
	// history serves what a source verdict is read against; nil when
	// the walk owes none.
	history sourcechain.Histories
}

// sessionHistories is sourcechain.Histories over the walk's git session.
// The session fetches each repository once; this binds its chains once,
// on the first read, so every later release of the repository is
// looked up in chains already verified (stele#570).
type sessionHistories struct {
	session *gitfetch.Session
	vp      *policy.Policy
	bv      verify.BundleVerifier
	bound   map[verify.Repository]*sourcechain.History
}

func newSessionHistories(s *gitfetch.Session, vp *policy.Policy, bv verify.BundleVerifier) *sessionHistories {
	return &sessionHistories{session: s, vp: vp, bv: bv, bound: map[verify.Repository]*sourcechain.History{}}
}

// History implements sourcechain.Histories. A fetch that failed is the
// session's to remember.
func (s *sessionHistories) History(ctx context.Context, r verify.Repository) (*sourcechain.History, error) {
	if h, ok := s.bound[r]; ok {
		return h, nil
	}

	g, err := s.session.Repo(ctx, r.Owner, r.Name)
	if err != nil {
		return nil, err
	}

	h := sourcechain.NewHistory(s.vp, r, fetchedRepo{Repo: g, session: s.session, of: r}, s.bv, func(string, ...any) {})
	s.bound[r] = h

	return h, nil
}

// fetchedRepo is a repository a session fetched, read for its tags and
// for the histories of its protected branches. A history goes through
// the session, which knows which ledgers it brought down.
type fetchedRepo struct {
	*gitrepo.Repo

	session *gitfetch.Session
	of      verify.Repository
}

// HistoryAt implements verify.HistorySource.
func (r fetchedRepo) HistoryAt(ctx context.Context, b *policy.ProtectedBranch, start string) (*chain.History, error) {
	return r.session.Snapshot(ctx, r.of.Owner, r.of.Name, start, *b.NotesRef)
}

// SourceVSA implements assert.DeepVerifier: the one read of a source
// verdict, over the repository's fetched history.
func (e *engineVerifier) SourceVSA(ctx context.Context, c verify.Coords, envelope []byte, pins verify.Pins) error {
	if e.history == nil {
		return errors.New("no history was fetched for source verdicts — the walk owes none")
	}

	h, err := e.history.History(ctx, c.Repository())
	if err != nil {
		return err
	}

	_, err = sourcechain.ReadVerdict(ctx, e.vp, c, pins, h, envelope, e.bv)

	return err
}

func (e *engineVerifier) Release(
	ctx context.Context, c verify.Coords, subjects []verify.Subject, sboms verify.SBOMs, pins verify.Pins,
	store *verify.StoreView,
) error {
	_, err := verify.Release(ctx, e.vp, c, subjects, sboms, pins, store, e.bv, func(string, ...any) {})

	return err
}

func (e *engineVerifier) VSA(
	ctx context.Context, c verify.Coords, subjects []verify.Subject, pins verify.Pins,
	store *verify.StoreView, demand verify.EnrichmentDemand,
) error {
	_, err := verify.VSA(ctx, e.vp, c, subjects, pins, store, e.bv, func(string, ...any) {}, demand)

	return err
}
