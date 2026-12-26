// The source verdict for a release tag (stele#391, stele#468): a
// signed statement binding the tag to its commit and to the level that
// commit's chain link already holds.
//
// `emit source-vsa` is its one producer. It proves the tag, finds the
// link at the tag's own target, signs and proves the envelope as a
// stranger would, and reads no release, no store and no registry — so
// it runs before a release exists, which is the only time a publisher
// that seals its releases at publish can still attach it.
//
// `emit vsa` no longer writes one. Where the policy owes a source
// verdict it reads the PUBLISHED envelope back (`--source-verdict`)
// through the one read `verify source-vsa` runs, and refuses unless the
// commit it binds is the one the release's own provenance names — the
// comparison only the release-verdict leg can make, because only it
// knows that commit. Where none is owed it is byte-for-byte what it was.

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/cli/sourcechain"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// registerSourceVerdictFlags adds the published source verdict's
// inputs to `emit vsa`.
func registerSourceVerdictFlags(fs *flag.FlagSet, ea *emitArgs) {
	fs.StringVar(&ea.gitDir, "git-dir", "",
		"local clone with the protected branches, their notes refs and the tag fetched (required when a source "+
			"verdict is owed)")
	fs.StringVar(&ea.sourceVerdictIn, "source-verdict", "",
		"the source verdict envelope the release published, from `emit source-vsa`, read and held against the "+
			"release's own commit (required when the policy owes one for the tag)")
}

// registerEmitSourceVSAFlags is `emit source-vsa`'s surface: the tag, the
// clone, and where the envelope goes.
func registerEmitSourceVSAFlags(fs *flag.FlagSet, ea *emitArgs) {
	fs.StringVar(&ea.tag, "tag", "", "release tag (required)")
	fs.StringVar(&ea.gitDir, "git-dir", "",
		"local clone with the protected branches, their notes refs and the tag fetched (required)")
	fs.StringVar(&ea.out, "out", "", "write the signed source verdict envelope here (required)")
}

// loadSourceVerdict decides, for `emit vsa`, whether the policy owes a
// source verdict for this run; when it does, the published
// envelope and the clone it is read against are required. Not owed,
// nothing is read and the flag is refused: an envelope nobody owes is
// a caller that misread its policy.
func (ea *emitArgs) loadSourceVerdict() error {
	duty := ea.sourceVerdictOwed()
	if !duty.Owed {
		if ea.sourceVerdictIn != "" {
			return fmt.Errorf("--source-verdict was given, but this release owes no source verdict: %s", duty.Why)
		}

		return nil
	}

	switch {
	case ea.p.Source == nil:
		return errors.New("a source verdict is owed but the policy declares no source section")
	case ea.gitDir == "":
		return errors.New("--git-dir is required: the policy owes a source verdict for the tag")
	case ea.sourceVerdictIn == "":
		return errors.New("--source-verdict is required: the policy owes a source verdict for the tag, " +
			"and this verdict holds the published one against the release's commit")
	}

	env, err := os.ReadFile(ea.sourceVerdictIn)
	if err != nil {
		return fmt.Errorf("reading the source verdict (--source-verdict): %w", err)
	}

	ea.sourceEnvelope = env
	ea.tags = ea.declared.Tags

	return nil
}

// loadSourceVSA reads `emit source-vsa`'s inputs and refuses, by name,
// a caller asking for a verdict nobody owes.
func (ea *emitArgs) loadSourceVSA() error {
	switch {
	case ea.tag == "":
		return errors.New("--tag is required")
	case ea.gitDir == "":
		return errors.New("--git-dir is required")
	case ea.out == "":
		return errors.New("--out is required")
	case ea.p.Source == nil:
		return errors.New("the policy declares no source section — a source verdict names its resource")
	}

	if err := ea.pin.load(ea); err != nil {
		return err
	}

	switch ap := ea.declared; {
	case ap.Tags == nil:
		return errors.New("the policy declares no tags section — a source verdict binds a signed " +
			"tag, and this policy owes none")
	case ap.Evidence == nil || ap.Evidence.SourceVerdictBundle == nil:
		return errors.New("the policy declares no evidence.sourceVerdictBundle — " +
			"nobody owes a source verdict")
	}

	if duty := ea.sourceVerdictOwed(); !duty.Owed {
		return fmt.Errorf("%s@%s owes no source verdict: %s", ea.coords.Slug(), ea.tag, duty.Why)
	}

	ea.tags = ea.declared.Tags

	return nil
}

// sourceVerdictOwed asks the one predicate the evidence walk asks
// (assert.SourceVerdictOwed) for this release's repository.
func (ea *emitArgs) sourceVerdictOwed() assert.SourceVerdictDuty {
	if ea.declared.Evidence == nil {
		return assert.SourceVerdictDuty{Why: "the policy declares no evidence section"}
	}

	return assert.SourceVerdictOwed(ea.declared.Evidence, ea.declared.Tags, ea.coords.Repo)
}

// runEmitSourceVSA produces the source verdict for one tag and writes
// its envelope — the mode reads no release, so it runs before one
// exists.
func runEmitSourceVSA(ctx context.Context, e *emitEnv, ea *emitArgs, out *command.Latch) error {
	workDir, err := os.MkdirTemp("", "stele-source-verdict-*")
	if err != nil {
		return fmt.Errorf("emit: staging directory: %w", err)
	}
	defer os.RemoveAll(workDir) //nolint:errcheck // best-effort cleanup of a temp dir

	when := e.Clock().UTC().Truncate(time.Second).Format(time.RFC3339)

	env, err := ea.sourceVerdict(ctx, e, when, workDir, out)
	if err != nil {
		return err
	}

	// An interrupted run publishes no verdict, whatever it had signed.
	if err := command.Interrupted(ctx); err != nil {
		return err
	}

	if err := command.WriteDoc("--out", ea.out, command.OwnerRW, command.Verbatim(append(env, '\n'))); err != nil {
		return fmt.Errorf("emit: writing the source verdict: %w", err)
	}

	out.Logf("emit: source verdict for %s@%s written to %s", ea.coords.Slug(), ea.coords.Tag, ea.out)

	return nil
}

// sourceVerdict proves the tag, finds the chain link at the tag's own
// target, renders the verdict, signs it and proves the bundle with a
// stranger's inputs — returning the envelope to write.
func (ea *emitArgs) sourceVerdict(
	ctx context.Context, e *emitEnv, when, workDir string, out *command.Latch,
) ([]byte, error) {
	g, err := e.openSourceGit(ctx, ea.gitDir)
	if err != nil {
		return nil, fmt.Errorf("emit: source verdict: %w", err)
	}

	target, tagProof, err := ea.releaseTag(ctx, e, g)
	if err != nil {
		return nil, err
	}

	// No release exists yet, so the only commit is the tag's own: the
	// comparison with the release's commit is `emit vsa`'s, made on the
	// published envelope (checkPublishedSourceVerdict).
	chains := verify.NewProtectedChains(ea.p, ea.coords.Repository(), g, ea.bv, out.Logf)

	link, err := chains.Link(ctx, target)
	if err != nil {
		return nil, fmt.Errorf("emit: source verdict for %s: %w", ea.coords.Tag, err)
	}

	verdict, err := verify.NewSourceVerdict(ea.coords, target, target, tagProof, link)
	if err != nil {
		return nil, err
	}

	stmt, err := verdict.Statement(ea.p, ea.coords, ea.policyURI, ea.machineryPin, when)
	if err != nil {
		return nil, err
	}

	signer := e.newSigner(workDir)
	if cerr := signer.Check(ctx); cerr != nil {
		return nil, fmt.Errorf("emit: source verdict: %w", cerr)
	}

	bundle, err := signer.Sign(ctx, verify.SourceVerdictPAE(stmt))
	if err != nil {
		return nil, fmt.Errorf("emit: source verdict: signing: %w", err)
	}

	env, err := verify.SourceVerdictEnvelope(stmt, bundle)
	if err != nil {
		return nil, fmt.Errorf("emit: source verdict: %w", err)
	}

	// The proof is the consumer's own read over the bytes about to be
	// written: an envelope `verify source-vsa` would refuse is never
	// emitted.
	pins := verify.Pins{Signer: ea.signerPin, Machinery: ea.machineryPin}
	if _, perr := verify.SourceVSA(ctx, ea.p, ea.coords, pins, target, chains, env, ea.bv); perr != nil {
		return nil, fmt.Errorf("emit: the source verdict just signed does not verify as published: %w", perr)
	}

	out.Logf("emit: source verdict for %s@%s: commit %s, levels %v",
		ea.coords.Slug(), ea.coords.Tag, target, verdict.Levels())

	return env, nil
}

// releaseTag reads the release tag out of the clone and proves it
// under the tags policy: annotated, minted by the declared tagger,
// signed, and verified at the floor the policy declares.
// Returns the commit the tag points at and the signature's verdict.
func (ea *emitArgs) releaseTag(ctx context.Context, e *emitEnv, g sourcechain.Tags) (string, *trust.TagVerdict, error) {
	tag := ea.coords.Tag

	target, obj, err := sourcechain.FindTag(ctx, g, tag)
	if err != nil {
		return "", nil, fmt.Errorf("emit: %w", err)
	}

	switch {
	case obj == nil:
		return "", nil, fmt.Errorf("emit: source verdict: tag %s is lightweight — no tagger and no signature to verify", tag)
	case obj.Tagger != *ea.tags.TaggerName:
		return "", nil, fmt.Errorf("emit: source verdict: tag %s was made by tagger %q, not the minting identity %q",
			tag, obj.Tagger, *ea.tags.TaggerName)
	case len(obj.Signature) == 0:
		return "", nil, fmt.Errorf("emit: source verdict: tag %s is unsigned", tag)
	}

	id, err := sourcechain.TagIdentity(*ea.tags.IdentityPattern, ea.issuer)
	if err != nil {
		return "", nil, fmt.Errorf("emit: source verdict: %w", err)
	}

	floor := trust.TagFloor(*ea.tags.ProofFloor.Floor)

	proof, err := e.verifyTagSignature(ctx, ea.rootJSON, obj.Payload, obj.Signature, id, floor)
	if err != nil {
		return "", nil, fmt.Errorf("emit: source verdict: tag %s signature refused (floor %s): %w", tag, floor, err)
	}

	return target, proof, nil
}

// checkPublishedSourceVerdict reads the source verdict the release
// published through the one read `verify source-vsa` runs, and refuses
// unless the commit it binds is the one the release was built from.
func (ea *emitArgs) checkPublishedSourceVerdict(
	ctx context.Context, e *emitEnv, release string, out *command.Latch,
) error {
	if ea.tags == nil {
		return nil
	}

	g, err := e.openSourceGit(ctx, ea.gitDir)
	if err != nil {
		return fmt.Errorf("emit: published source verdict: %w", err)
	}

	pins := verify.Pins{Signer: ea.signerPin, Machinery: ea.machineryPin}

	history := sourcechain.NewHistory(ea.p, ea.coords.Repository(), g, ea.bv, out.Logf)

	sv, err := sourcechain.ReadVerdict(ctx, ea.p, ea.coords, pins, history, ea.sourceEnvelope, ea.bv)
	if err != nil {
		return fmt.Errorf("emit: the published source verdict does not verify: %w", err)
	}

	if sv.Commit() != release {
		return fmt.Errorf("emit: the published source verdict binds %s to commit %s, but the release was built "+
			"from %s", ea.coords.Tag, sv.Commit(), release)
	}

	out.Logf("emit: published source verdict for %s@%s holds: commit %s", ea.coords.Slug(), ea.coords.Tag, release)

	return nil
}
