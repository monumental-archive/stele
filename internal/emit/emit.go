// Package emit is the emission engine behind `stele emit` — the
// producer half of the evidence layer, replacing the canon's bash
// emitter (chain.sh, emit.sh, lib.sh, append.sh). It renders the JSON
// that gets signed and owns the ledger append; it never signs:
// signing stays behind the Signer seam (cosign in production), so the
// capability boundary — the Fulcio identity — lives strictly above
// this code.
//
// The .github#434 defect class is made unrepresentable here, not
// fixed: the ledger digest is chain.SHA256Hex, the same function the
// verify walk calls; a predecessor's hash is computed from the note
// blob READ BACK out of the object store, never from bytes this
// process wrote; and the whole discover→sign→append sequence is one
// compare-and-swap attempt — a rejected push refetches and rebuilds,
// so the hash that lands was computed against the state that won.
package emit

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"github.com/monumental-archive/stele/internal/claims"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/verify"
)

// Git is the repository surface the chain leg reads and writes,
// composed of its read half and its ledger half. The implementation
// (gitrepo) carries remote and credentials; the engine only ever
// says fetch and push.
type Git interface {
	GitReader
	GitLedger
}

// GitReader is the read half: the history a walk reads, taken whole
// before the walk starts, and the store's own answer about one
// revision. Note is the read that sees what this run wrote; a history
// already taken never does.
type GitReader interface {
	verify.HistorySource
	Parents(ctx context.Context, rev string) ([]string, error)
	Note(ctx context.Context, rev string) ([]byte, error)
	CommitTime(ctx context.Context, rev string) (string, error)
	IsAncestor(ctx context.Context, rev, ref string) (bool, error)
}

// GitLedger is the write-and-prove half: note writes, the notes-ref
// network pair, and the two preflight proofs — CommitterIdent proves
// the storage identity is usable, DryRunPushNotes proves the push
// can land before signing mints anything irreversible (#236).
type GitLedger interface {
	AddNote(ctx context.Context, rev string, note []byte) error
	FetchNotes(ctx context.Context) error
	PushNotes(ctx context.Context) error
	CommitterIdent(ctx context.Context) error
	DryRunPushNotes(ctx context.Context, rev string) error
}

// Signer signs one payload and returns the Sigstore bundle JSON. The
// production implementation execs cosign under the workflow's OIDC
// identity; the engine never holds key material or a certificate.
type Signer interface {
	Sign(ctx context.Context, payload []byte) ([]byte, error)
	// Check proves the signing tool is present and executable before
	// the run makes any irreversible mark.
	Check(ctx context.Context) error
}

// BlobVerifier is the self-check boundary: every bundle this engine
// writes into a note is first verified with exactly a stranger's
// inputs — the published identity and the statement digest. It is
// the chain verifier's own seam (verify.Signatures), because the link
// a run extends is judged by the verifier's source-signing rule,
// never by a copy of it (stele#389).
type BlobVerifier = verify.Signatures

// Logf receives progress lines; the caller owns the stream.
type Logf func(format string, args ...any)

// serverURL is the host every GitHub identity and repository URI
// lives under — buildType semantics, so code, not policy.
const serverURL = "https://github.com"

var (
	revRE  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	refRE  = regexp.MustCompile(`^refs/.+$`)
	nameRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// level computes the honest source level for one revision — the same
// rule the verify engine applies to a tip link, shared by intent so
// the emitter and the verifier cannot disagree by construction:
// the branch's target when every required property whose continuity
// start predates the commit is present; the underclaim level when one
// is missing, when the branch's healed-continuity stance refuses
// healed links, or when a healed link cannot PROVE rule continuity
// across its gap (no readable change times, or a contributing ruleset
// changed at or after the commit). A guard that cannot prove
// under-claims; it never guesses.
// requiredAt returns the properties the policy declares for one
// level of one branch, or none when it claims nothing there.
func requiredAt(pb *policy.ProtectedBranch, want string) []policy.RequiredProperty {
	for i := range pb.Levels {
		if *pb.Levels[i].Level == want {
			return pb.Levels[i].RequiredProperties
		}
	}

	return nil
}

func level(
	p *policy.Policy, pb *policy.ProtectedBranch, payload *claims.Payload,
	commitTime time.Time, healed bool, log Logf,
) (string, error) {
	present := payload.Properties()

	// The properties that establish the level being claimed. The
	// policy declares them per level (docs/policy-schema.md), and the
	// emitter reads the entry for the level it is about to claim —
	// the same entry the judge reads when it checks this link back,
	// so emitter and verifier cannot disagree about what the claim
	// required.
	for _, rp := range requiredAt(pb, *pb.TargetLevel) {
		since, err := time.Parse(time.RFC3339, *rp.Since)
		if err != nil {
			return "", fmt.Errorf("emit: policy since for %s: %w", *rp.Name, err)
		}

		if since.After(commitTime) {
			continue // not yet required when this commit landed
		}

		if !present[*rp.Name] {
			log("emit: required property %s is not live — under-claiming %s", *rp.Name, *p.Source.UnderclaimLevel)

			return *p.Source.UnderclaimLevel, nil
		}
	}

	if healed {
		if !*p.Source.HealedContinuity {
			log("emit: healed link and the policy refuses healed continuity — under-claiming %s", *p.Source.UnderclaimLevel)

			return *p.Source.UnderclaimLevel, nil
		}

		if maxE, ok := payload.Horizon(); !ok || maxE >= commitTime.Unix() {
			log("emit: healed link and ruleset continuity across the gap is unprovable — under-claiming %s",
				*p.Source.UnderclaimLevel)

			return *p.Source.UnderclaimLevel, nil
		}
	}

	return *pb.TargetLevel, nil
}
