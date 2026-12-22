// This file: the chain leg — per push, walk first-parent from the
// pushed revision, emit a link for it and for every hole earlier
// lapses left (each marked repaired), and append the ledger with a
// compare-and-swap push. The provenance predicate is the org's
// documented format (internal/chain); the summary half is the spec's
// VSA, derived from the just-signed-and-verified provenance only —
// the L2+ requirement that a VSA summarise SCS-issued provenance.

package emit

import (
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/claims"
	"github.com/monumental-archive/stele/internal/dsse"
	"github.com/monumental-archive/stele/internal/intoto"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
	"github.com/monumental-archive/stele/internal/vsa"
)

// pushAttempts bounds the compare-and-swap loop. Same-repo runs are
// serialized by the workflow's concurrency group, so more than a
// couple of rejections means something is genuinely wrong.
const pushAttempts = 3

// ChainInputs is everything one chain emission needs beyond the
// engine's seams. Actor identifies who triggered the emitting run —
// for a healed link that is the healer, the documented honest value.
type ChainInputs struct {
	Owner, Repo string
	Ref         string // the protected branch's fully qualified ref
	Rev         string // the pushed revision
	Genesis     bool
	// WorkflowRef is the runtime's own workflow identity
	// (GITHUB_WORKFLOW_REF). When present it must BE the reserved
	// identity the policy names — the guard that keeps an emitter
	// invoked from an unreserved path from minting links nobody can
	// verify against the published contract. Empty means the runtime
	// offered no claim (a local run); the caller decides whether that
	// is acceptable, and the cutover makes it required in CI.
	WorkflowRef  string
	ActorLogin   string
	ActorID      string
	MachineryRef string // the commit the policy tree is pinned at
	PolicyURI    string // where a stranger reads the policy at that pin
	Claims       *claims.Payload
}

// Chain runs one emission: discovery, per-revision link assembly and
// signing, the local note writes, and the compare-and-swap push. A
// rejected push refetches the notes ref and rebuilds every link —
// the predecessor hash is recomputed against the state that wins,
// which is what closes the lost-update window structurally
// (.github#434 rule 3).
func Chain(
	p *policy.Policy, in *ChainInputs,
	g Git, s Signer, bv BlobVerifier, now func() time.Time, log Logf,
) error {
	e, err := newChainRun(p, in, g, s, bv, now, log)
	if err != nil {
		return err
	}

	if err := e.preflight(true); err != nil {
		return err
	}

	for attempt := 1; attempt <= pushAttempts; attempt++ {
		if attempt > 1 {
			if ferr := g.FetchNotes(); ferr != nil {
				return fmt.Errorf("emit: refetching the notes ref: %w", ferr)
			}
		}

		emitted, err := e.once()
		if err != nil {
			return err
		}

		if len(emitted) == 0 {
			log("emit: every revision since genesis already carries a link — nothing to emit")

			return nil
		}

		if err := g.PushNotes(); err == nil {
			log("emit: %d chain link(s) pushed (attempt %d)", len(emitted), attempt)

			return nil
		}

		log("emit: notes push rejected (attempt %d) — refetching and rebuilding against the moved ledger", attempt)
	}

	return fmt.Errorf("emit: the notes ref would not fast-forward after %d attempts", pushAttempts)
}

// ChainLinks is the signing half of Chain on its own (stele#390):
// everything up to and including the stranger's self-verification
// and the note writes, then it stops — no push, and no push proof,
// because the job that signs must not hold the grant a push needs.
// It returns the revisions it linked, oldest first; the caller reads
// each stored note back out of g and hands the bytes to the append
// half, which judges them as a stranger would. Chain is this half
// followed by the push, so the two cannot drift.
func ChainLinks(
	p *policy.Policy, in *ChainInputs,
	g Git, s Signer, bv BlobVerifier, now func() time.Time, log Logf,
) ([]string, error) {
	e, err := newChainRun(p, in, g, s, bv, now, log)
	if err != nil {
		return nil, err
	}

	if perr := e.preflight(false); perr != nil {
		return nil, perr
	}

	emitted, err := e.once()
	if err != nil {
		return nil, err
	}

	if len(emitted) == 0 {
		log("emit: every revision since genesis already carries a link — nothing to emit")
	}

	return emitted, nil
}

// newChainRun validates one emission's inputs and binds its state.
func newChainRun(
	p *policy.Policy, in *ChainInputs,
	g Git, s Signer, bv BlobVerifier, now func() time.Time, log Logf,
) (*chainRun, error) {
	if in == nil {
		return nil, errors.New("emit: no inputs")
	}

	if p.Source == nil {
		return nil, errors.New("emit: the policy declares no source section — the chain emitter needs one")
	}

	pb, err := validateChainInputs(p, in)
	if err != nil {
		return nil, err
	}

	onBranch, err := g.IsAncestor(in.Rev, in.Ref)
	if err != nil {
		return nil, err
	}

	if !onBranch {
		return nil, fmt.Errorf("emit: %s is not on %s — the emitter attests protected-ref revisions only", in.Rev, in.Ref)
	}

	repo := verify.Repository{Owner: in.Owner, Name: in.Repo}
	sign := verify.NewSourceSigning(p, repo, bv)

	return &chainRun{
		p: p, pb: pb, in: in, g: g, s: s, bv: bv, now: now, log: log,
		repo: repo, id: sign.Current(), sign: sign,
	}, nil
}

// validateChainInputs refuses inputs that could not name an honest
// emission, and resolves the protected branch the policy governs.
func validateChainInputs(p *policy.Policy, in *ChainInputs) (*policy.ProtectedBranch, error) {
	switch {
	case !nameRE.MatchString(in.Owner) || !nameRE.MatchString(in.Repo):
		return nil, fmt.Errorf("emit: owner/repo %q/%q is not a plausible repository", in.Owner, in.Repo)
	case !revRE.MatchString(in.Rev):
		return nil, fmt.Errorf("emit: revision %q is not a full commit digest", in.Rev)
	case !refRE.MatchString(in.Ref):
		return nil, fmt.Errorf("emit: ref %q is not fully qualified", in.Ref)
	case !revRE.MatchString(in.MachineryRef):
		return nil, fmt.Errorf(
			"emit: machinery ref %q is not a commit digest — the policy tree must be pinned by full SHA so the VSA can carry"+
				" its digest", in.MachineryRef,
		)
	case in.PolicyURI == "":
		return nil, errors.New("emit: a policy URI is required — a signed verdict naming no policy must never recur")
	case in.ActorLogin == "" || in.ActorID == "":
		return nil, errors.New("emit: the triggering actor is required — the History requirement records who")
	case in.Claims == nil:
		return nil, errors.New("emit: a claims payload is required")
	}

	if err := in.Claims.Validate(); err != nil {
		return nil, err
	}

	branch := branchName(in.Ref)
	for i := range p.Source.ProtectedBranches {
		if *p.Source.ProtectedBranches[i].Name == branch {
			return &p.Source.ProtectedBranches[i], nil
		}
	}

	return nil, fmt.Errorf("emit: branch %q is not a protected branch in the policy", branch)
}

// branchName maps a fully qualified ref to the branch the policy
// names — the final segment, the same rule the verify verb applies.
// The ref passed refRE, so a slash is always present.
func branchName(ref string) string {
	return ref[strings.LastIndex(ref, "/")+1:]
}

// chainRun is one emission attempt's state.
type chainRun struct {
	p   *policy.Policy
	pb  *policy.ProtectedBranch
	in  *ChainInputs
	g   Git
	s   Signer
	bv  BlobVerifier
	now func() time.Time
	log Logf
	// repo is the repository the run emits for; id is the identity
	// every new link is signed under.
	repo verify.Repository
	id   trust.Identity
	// sign is the chain verifier's source-signing rule: the link this
	// run extends is judged by it, never by a copy (stele#389).
	sign *verify.SourceSigning
}

// preflight proves the run can finish before anything irreversible
// happens (#236, the preflight.sh contract folded into the engine):
// signing mints certificates into an append-only log, so every
// environment assumption the later steps make is asserted first,
// each with its own named refusal. The identity guard rides here
// too: an emitter running under an unreserved workflow path would
// mint links nobody can verify against the published contract.
//
// provePush is false only for the signing half alone (ChainLinks):
// the push proof needs the very grant that half must not hold, and
// the append half proves the push by making it.
func (e *chainRun) preflight(provePush bool) error {
	if e.in.WorkflowRef == "" {
		// An emitter that cannot state its own workflow identity
		// cannot prove it runs under the reserved path, and an
		// unprovable identity must not sign. The logged-skip grace
		// existed only for the cutover window (stele#69 item 4).
		return errors.New(
			"emit: the runtime offered no workflow identity (GITHUB_WORKFLOW_REF) — the reserved-path guard cannot run",
		)
	}

	if got := serverURL + "/" + e.in.WorkflowRef; got != e.id.SAN {
		return fmt.Errorf(
			"emit: invoked from %q — the emitter runs only under the reserved identity %q", got, e.id.SAN,
		)
	}

	if err := e.s.Check(); err != nil {
		return fmt.Errorf("emit: preflight: %w", err)
	}

	if err := e.g.CommitterIdent(); err != nil {
		return fmt.Errorf("emit: preflight: %w", err)
	}

	// At genesis there is no ledger to prove a fast-forward against;
	// every later emission proves the push before signing.
	if provePush && !e.in.Genesis {
		if err := e.g.DryRunPushNotes(e.in.Rev); err != nil {
			return fmt.Errorf("emit: preflight: %w", err)
		}
	}

	return nil
}

// once discovers what needs a link against the CURRENT local ledger
// state and emits it: build, sign, self-verify, write. Returns the
// revisions linked, oldest first; none means the ledger already
// covers everything and there is nothing to push.
func (e *chainRun) once() ([]string, error) {
	heal, tail, err := e.discover()
	if err != nil {
		return nil, err
	}

	if len(heal) == 0 {
		return nil, nil
	}

	if tail != "" {
		if err := e.verifyTail(tail); err != nil {
			return nil, err
		}
	}

	for _, rev := range heal {
		if err := e.link(rev, tail); err != nil {
			return nil, err
		}

		tail = rev
	}

	return heal, nil
}

// discover walks first-parent from the pushed revision toward the
// root, collecting unlinked revisions until the genesis link ends the
// walk. It returns the heal list oldest-first and the ledger tail —
// the nearest linked first-parent ancestor of the pushed revision,
// the newest pre-run emission. Genesis founds instead: it requires a
// history bearing no link at all and heals exactly the pushed
// revision; a gap is debt, never a reason to re-found.
//
//nolint:gocritic // unnamedResult: the pair is documented above — the heal list and the ledger tail
func (e *chainRun) discover() ([]string, string, error) {
	var holes []string

	var tail string

	sawLink, genesisFound := false, false

	for c := e.in.Rev; c != ""; {
		note, err := e.g.Note(c)
		if err != nil {
			return nil, "", fmt.Errorf("emit: note for %s: %w", c, err)
		}

		link, isLink := decodeLink(note)
		if isLink {
			sawLink = true

			if tail == "" && c != e.in.Rev {
				tail = c
			}

			genesis, gerr := linkIsGenesis(link)
			if gerr != nil {
				return nil, "", fmt.Errorf("emit: link at %s: %w", c, gerr)
			}

			if genesis {
				genesisFound = true

				break
			}
		} else {
			holes = append(holes, c)
		}

		next, perr := e.g.Parent(c)
		if perr != nil {
			return nil, "", fmt.Errorf("emit: parent of %s: %w", c, perr)
		}

		c = next
	}

	if e.in.Genesis {
		if sawLink {
			return nil, "", errors.New(
				"emit: genesis refused — a chain link already exists on this history; a gap is debt, not a new founding",
			)
		}

		e.log("emit: genesis: founding the chain at %s", e.in.Rev)

		return []string{e.in.Rev}, "", nil
	}

	if !genesisFound {
		return nil, "", errors.New(
			"emit: no genesis link on this history — found the chain first with a genesis dispatch",
		)
	}

	// A walk that found genesis and left holes necessarily passed a
	// link other than the pushed revision (genesis itself at the
	// least), so tail is set whenever heal is non-empty.

	// Oldest first: healing in order keeps every emitted link's
	// ledger predecessor already written by the time its turn comes.
	heal := make([]string, 0, len(holes))
	for _, hole := range slices.Backward(holes) {
		heal = append(heal, hole)
	}

	if len(heal) > 1 {
		e.log("emit: healing %d unattested revision(s) left by earlier lapses — see their repaired markers", len(heal)-1)
	}

	return heal, tail, nil
}

// decodeLink reports whether note bytes are a chain link — the same
// deliberately lenient read as the verify walk: scaffolding notes are
// not links, but once something decodes as a link every subsequent
// defect refuses.
func decodeLink(note []byte) (*chain.Note, bool) {
	if note == nil {
		return nil, false
	}

	link, err := jsonx.DecodeBytes[chain.Note](note)
	if err != nil {
		return nil, false
	}

	if err := link.Validate(); err != nil {
		return nil, false
	}

	return link, true
}

// linkIsGenesis reads a validated link's ledger interpretation.
func linkIsGenesis(link *chain.Note) (bool, error) {
	stmtBytes, err := dsse.DecodeBase64(*link.Provenance.Statement)
	if err != nil {
		return false, fmt.Errorf("provenance statement: %w", err)
	}

	stmt, err := jsonx.DecodeBytes[intoto.Statement](stmtBytes)
	if err != nil {
		return false, fmt.Errorf("provenance statement: %w", err)
	}

	pred, err := jsonx.DecodeBytes[chain.Predicate](stmt.Predicate)
	if err != nil {
		return false, fmt.Errorf("predicate: %w", err)
	}

	_, genesis, err := pred.Ledger()
	if err != nil {
		return false, err
	}

	return genesis, nil
}

// verifyTail proves the pre-existing link this run signs on top of,
// with exactly a stranger's inputs: a published source-signing
// identity over the exact statement bytes, as the chain verifier's
// rule classifies it, and a subject naming the revision the note
// sits on. Extending a chain past a link that fails the published
// contract is never a fallback.
func (e *chainRun) verifyTail(rev string) error {
	note, err := e.g.Note(rev)
	if err != nil {
		return fmt.Errorf("emit: note for %s: %w", rev, err)
	}

	link, isLink := decodeLink(note)
	if !isLink {
		return fmt.Errorf("emit: the ledger tail at %s is not a chain link", rev)
	}

	signing, stmtBytes, err := e.classify(rev, link)
	if err != nil {
		return err
	}

	if oerr := e.judgeOrder(rev, link, signing); oerr != nil {
		return oerr
	}

	stmt, err := jsonx.DecodeBytes[intoto.Statement](stmtBytes)
	if err != nil {
		return fmt.Errorf("emit: tail at %s: statement: %w", rev, err)
	}

	if err := subjectNamesRevision(stmt, rev); err != nil {
		return fmt.Errorf("emit: link at %s attests a different revision than the commit it annotates: %w", rev, err)
	}

	return nil
}

// classify asks the chain verifier's rule which identity signed one
// existing link's provenance half, and returns the exact statement
// bytes that signature covers.
func (e *chainRun) classify(rev string, link *chain.Note) (verify.Signing, []byte, error) {
	stmtBytes, err := dsse.DecodeBase64(*link.Provenance.Statement)
	if err != nil {
		return verify.Signing{}, nil, fmt.Errorf("emit: link at %s: statement: %w", rev, err)
	}

	signing, err := e.sign.Classify(rev, link.Provenance.Bundle, chain.SHA256Hex(dsse.PAE(chain.StatementType, stmtBytes)))
	if err != nil {
		return verify.Signing{}, nil, fmt.Errorf(
			"emit: link at %s does not verify against %s — refusing to extend a chain that fails the published root"+
				" of trust: %w", rev, e.id.SAN, err,
		)
	}

	return signing, stmtBytes, nil
}

// judgeOrder applies the rule's order to the chain this run extends.
// With no legacy identity declared every link verifies under the one
// identity and there is no order to judge: the tail alone is proven,
// as before stele#389. With one declared, every link from the tail
// back to genesis is classified and the rule judges them genesis
// first — a legacy tail after a current link is the reversal the
// rule refuses.
func (e *chainRun) judgeOrder(tail string, tailLink *chain.Note, tailSigning verify.Signing) error {
	if e.p.Source.LegacyIdentity == nil {
		return nil
	}

	signings := []verify.Signing{tailSigning}

	for rev, link := tail, tailLink; ; {
		genesis, err := linkIsGenesis(link)
		if err != nil {
			return fmt.Errorf("emit: link at %s: %w", rev, err)
		}

		if genesis {
			break
		}

		rev, link, err = e.olderLink(rev)
		if err != nil {
			return err
		}

		signing, _, err := e.classify(rev, link)
		if err != nil {
			return err
		}

		signings = append(signings, signing)
	}

	slices.Reverse(signings)

	changedAt, err := e.sign.Order(signings)
	if err != nil {
		return fmt.Errorf("emit: refusing to extend the chain: %w", err)
	}

	if changedAt != "" {
		e.log("emit: source signing identity changed at %s", changedAt)
	}

	return nil
}

// olderLink walks first-parent from rev to the nearest older revision
// carrying a link. Revisions between are holes this run heals; they
// are not links and carry no signer.
func (e *chainRun) olderLink(rev string) (string, *chain.Note, error) {
	for c := rev; ; {
		next, err := e.g.Parent(c)
		if err != nil {
			return "", nil, fmt.Errorf("emit: parent of %s: %w", c, err)
		}

		if next == "" {
			return "", nil, fmt.Errorf("emit: the walk from %s ended before a genesis link", rev)
		}

		note, err := e.g.Note(next)
		if err != nil {
			return "", nil, fmt.Errorf("emit: note for %s: %w", next, err)
		}

		if link, isLink := decodeLink(note); isLink {
			return next, link, nil
		}

		c = next
	}
}

// subjectNamesRevision requires the statement to attest exactly this
// revision — content judged, never position.
func subjectNamesRevision(stmt *intoto.Statement, rev string) error {
	found := false

	for i, sub := range stmt.Subject {
		got, ok := sub.Digest[intoto.AlgGitCommit]
		if !ok {
			continue
		}

		if got != rev {
			return fmt.Errorf("subject[%d] attests %s", i, got)
		}

		found = true
	}

	if !found {
		return errors.New("no subject carries a gitCommit digest")
	}

	return nil
}

// link emits one chain link: the provenance statement, its signature,
// the self-verification with a stranger's inputs, the level computed
// from the VERIFIED statement, the VSA derived from it, and the note
// written to the object store.
func (e *chainRun) link(rev, tail string) error {
	prov, err := e.provenance(rev, tail)
	if err != nil {
		return err
	}

	provBundle, err := e.signAndProve(prov.bytes)
	if err != nil {
		return fmt.Errorf("emit: provenance for %s: %w", rev, err)
	}

	lvl, err := level(e.p, e.pb, e.in.Claims, prov.commitTime, prov.healed, e.log)
	if err != nil {
		return err
	}

	vsaBytes, err := e.summary(rev, lvl)
	if err != nil {
		return err
	}

	vsaBundle, err := e.signAndProve(vsaBytes)
	if err != nil {
		return fmt.Errorf("emit: vsa for %s: %w", rev, err)
	}

	note, err := assembleNote(prov.bytes, provBundle, vsaBytes, vsaBundle)
	if err != nil {
		return fmt.Errorf("emit: note for %s: %w", rev, err)
	}

	if aerr := e.g.AddNote(rev, note); aerr != nil {
		return aerr
	}

	// Read back what git actually stored (stripspace included) and
	// require it to still be this link: the bytes the NEXT link's
	// ledgerPrev will hash are the stored bytes, nothing else
	// (.github#434 rule 2), so storage mangling the note into
	// something else must refuse here, not verify red later.
	stored, err := e.g.Note(rev)
	if err != nil {
		return fmt.Errorf("emit: reading back the note for %s: %w", rev, err)
	}

	if _, isLink := decodeLink(stored); !isLink {
		return fmt.Errorf("emit: the stored note for %s no longer decodes as a link — refusing to extend it", rev)
	}

	marker := ""
	if prov.healed {
		marker = " (healed)"
	}

	e.log("emit: emitted %s for %s%s", lvl, rev, marker)

	return nil
}

// provDoc is one rendered provenance: the statement bytes and the two
// facts the level computation judges.
type provDoc struct {
	bytes      []byte
	healed     bool
	commitTime time.Time
}

// provenance renders the provenance statement for one revision.
func (e *chainRun) provenance(rev, tail string) (*provDoc, error) {
	parents, err := e.g.Parents(rev)
	if err != nil {
		return nil, err
	}

	ctStr, err := e.g.CommitTime(rev)
	if err != nil {
		return nil, err
	}

	commitTime, err := time.Parse(time.RFC3339, ctStr)
	if err != nil {
		return nil, fmt.Errorf("emit: commit time of %s: %w", rev, err)
	}

	ledgerPrev, err := e.ledgerPrev(tail)
	if err != nil {
		return nil, err
	}

	actorID, err := jsonx.Marshal(e.in.ActorID)
	if err != nil {
		return nil, fmt.Errorf("emit: actor id: %w", err)
	}

	repository := serverURL + "/" + e.repo.Slug()

	pred := chain.Predicate{
		Repository:   &repository,
		Ref:          &e.in.Ref,
		Parents:      parents,
		Actor:        &chain.Actor{Login: &e.in.ActorLogin, ID: actorID},
		CommitTime:   &ctStr,
		RulesReadAt:  e.in.Claims.RulesReadAt,
		Controls:     *e.in.Claims.Controls,
		LedgerPrev:   ledgerPrev,
		MachineryRef: &e.in.MachineryRef,
	}

	if len(parents) > 0 {
		pred.RevisionParent = &parents[0]
	}

	healed := rev != e.in.Rev
	if healed {
		at := e.nowUTC()
		pred.Repaired = &chain.Repaired{At: &at}
	}

	if pred.Parents == nil {
		pred.Parents = []string{}
	}

	if pred.Controls == nil {
		pred.Controls = []chain.Control{}
	}

	stmt, err := e.statement(rev, *e.p.Source.ProvenancePredicateType, pred)
	if err != nil {
		return nil, err
	}

	return &provDoc{bytes: stmt, healed: healed, commitTime: commitTime}, nil
}

// ledgerPrev renders the ledger pointer: null exactly at genesis,
// otherwise the tail revision and the SHA-256 of its note blob as
// read back OUT of the object store — never bytes this process wrote
// (.github#434 rule 2), and through the same digest function the
// verify walk proves against (rule 1).
func (e *chainRun) ledgerPrev(tail string) (jsonx.Raw, error) {
	if tail == "" {
		return jsonx.Raw("null"), nil
	}

	stored, err := e.g.Note(tail)
	if err != nil {
		return nil, fmt.Errorf("emit: note for %s: %w", tail, err)
	}

	if stored == nil {
		return nil, fmt.Errorf("emit: the ledger tail %s has no note — the chain has no tail to extend", tail)
	}

	sha := chain.SHA256Hex(stored)

	return jsonx.Marshal(chain.Pointer{Revision: &tail, NoteSHA256: &sha})
}

// summary renders the VSA statement for one revision from the level
// and properties of its just-verified provenance — through the one
// predicate assembler both of the org's VSA kinds share.
func (e *chainRun) summary(rev, lvl string) ([]byte, error) {
	levels := []string{lvl}
	for _, ctl := range *e.in.Claims.Controls {
		levels = append(levels, *ctl.Property)
	}

	pred, err := vsa.New(
		e.id.SAN,
		e.nowUTC(),
		e.repo.Expand(*e.p.Source.ResourceURI),
		e.in.PolicyURI, e.in.MachineryRef,
		vsa.ResultPassed,
		levels,
	)
	if err != nil {
		return nil, fmt.Errorf("emit: vsa for %s: %w", rev, err)
	}

	return e.statement(rev, vsa.PredicateType, pred)
}

// statement wraps one predicate in the in-toto statement the chain
// carries: the revision as subject, addressed by commit URI and
// gitCommit digest, annotated with the source ref — validated through
// the same consumer types the verify walk decodes with, so an emitted
// statement the walk would refuse is unrepresentable.
func (e *chainRun) statement(rev, predicateType string, pred any) ([]byte, error) {
	predRaw, err := jsonx.Marshal(pred)
	if err != nil {
		return nil, fmt.Errorf("emit: predicate for %s: %w", rev, err)
	}

	annotations, err := jsonx.Marshal(map[string][]string{"sourceRefs": {e.in.Ref}})
	if err != nil {
		return nil, fmt.Errorf("emit: annotations for %s: %w", rev, err)
	}

	uri := serverURL + "/" + e.repo.Slug() + "/commit/" + rev
	stype := intoto.StatementType
	stmt := intoto.Statement{
		Type: &stype,
		Subject: []intoto.ResourceDescriptor{{
			URI:         &uri,
			Digest:      map[string]string{intoto.AlgGitCommit: rev},
			Annotations: annotations,
		}},
		PredicateType: &predicateType,
		Predicate:     predRaw,
	}

	if err := stmt.Validate(); err != nil {
		return nil, fmt.Errorf("emit: statement for %s: %w", rev, err)
	}

	return jsonx.Marshal(stmt)
}

// signAndProve signs one statement and immediately verifies the
// returned bundle with exactly the stranger's inputs — the published
// identity and the statement digest, nothing this run knows that a
// consumer does not. A signature that does not verify against the
// published contract refuses the run.
func (e *chainRun) signAndProve(stmtBytes []byte) (jsonx.Raw, error) {
	// The signature covers PAE(type, statement), never the bare
	// statement bytes — DSSE's payload-type authentication, so a
	// signed statement cannot be replayed as another document kind.
	pae := dsse.PAE(chain.StatementType, stmtBytes)

	bundle, err := e.s.Sign(pae)
	if err != nil {
		return nil, fmt.Errorf("signing: %w", err)
	}

	if _, verr := e.bv.Blob(bundle, e.id, chain.SHA256Hex(pae)); verr != nil {
		return nil, fmt.Errorf(
			"the bundle just signed does not verify against %s — the certificate identity is not the published"+
				" contract: %w", e.id.SAN, verr,
		)
	}

	return bundle, nil
}

// assembleNote renders the version-3 chain link: statements base64
// so the signed bytes survive any JSON re-encoding of the note,
// bundles as JSON for tooling — validated through the consumer type
// before a byte is written.
func assembleNote(provBytes, provBundle, vsaBytes, vsaBundle []byte) ([]byte, error) {
	version := chain.NoteV3
	payloadType := chain.StatementType
	provStmt := base64.StdEncoding.EncodeToString(provBytes)
	vsaStmt := base64.StdEncoding.EncodeToString(vsaBytes)

	note := chain.Note{
		Version:    &version,
		Provenance: &chain.Envelope{PayloadType: &payloadType, Statement: &provStmt, Bundle: provBundle},
		VSA:        &chain.Envelope{PayloadType: &payloadType, Statement: &vsaStmt, Bundle: vsaBundle},
	}

	if err := note.Validate(); err != nil {
		return nil, err
	}

	return jsonx.Marshal(note)
}

// nowUTC renders the engine clock as the second-granular UTC moment
// evidence records.
func (e *chainRun) nowUTC() string {
	return e.now().UTC().Truncate(time.Second).Format(time.RFC3339)
}
