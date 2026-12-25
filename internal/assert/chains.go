// The chain-coverage audit (stele#94): for every repository in the
// population, either a founded source chain verifies end to end over
// every protected branch, or the repository is a DECLARED exception.
// An unactivated repository with no declared exception is a finding
// (the #266 rule): the population is enumerated, never the enrolled
// set, because an unactivated repo is silent by construction — the
// same defect as a release shipping without its SBOM with every
// board green.
//
// Absence is judged HERE, before the engine: a branch whose ledger
// carries no link is unactivated, and handing it to the chain walk
// would refuse it as an evidence failure — the wrong verdict for
// absence. Each protected branch founds its own chain in its own
// ledger, so each is asked by itself. A FOUNDED chain that fails to
// verify is never excusable: the declared exceptions carry the
// unactivated assertion alone, so an opt-out can only ever excuse
// absence, structurally.
//
// The walk needs git and fetches what it reads itself (stele#384): the
// ledgers, the branch tips and every note come from one fetch per
// repository — no checkout, no source — read through the same surface
// verify.Chain already walks. The verification itself sits behind
// ChainVerifier so every guard branch here is table-tested; the CLI
// binds the real engine.

package assert

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/population"
	"github.com/monumental-archive/stele/internal/report"
)

// ChainVerifier proves one repository's chain on one branch —
// the trust boundary behind a seam. The CLI binds verify.Chain over
// the fetched history; tests script it.
type ChainVerifier interface {
	// Verify walks and cryptographically verifies one protected
	// branch's chain, returning the number of links it proved.
	Verify(ctx context.Context, owner, repo string, b *policy.ProtectedBranch) (int, error)
}

// assertionUnactivated is the one assertion a declared chains
// exception may excuse. Chain-defect findings carry a different
// assertion, so a founded-but-broken chain can never be opted out.
const assertionUnactivated = "unactivated"

// assertionChains is the check a founded chain's defect is found by.
const assertionChains = "chains"

// Chains walks the population and seals the coverage verdict.
// branches is the policy's protected branches — the ONE declaration of
// which branches owe a chain and where each one's ledger lives;
// restating them here would be a second source of truth.
// runFacts are the caller's facts about the run itself — the trust
// material it held, which the walk cannot know.
func Chains(
	ctx context.Context, pol *Policy, pop *population.Set, git GitReader, cv ChainVerifier,
	branches []policy.ProtectedBranch, j *report.Journal, log Logf, runFacts ...report.Fact,
) (*report.Report, error) {
	cp := pol.Chains
	if cp == nil {
		return nil, errors.New("assert: the policy declares no chains section")
	}

	//mutants:equivalent conditional_binary 5 == <= a length is never negative
	if len(branches) == 0 {
		return nil, errors.New("assert: chains needs at least one protected branch")
	}

	org := pop.Owner()

	repos, err := ChainsSubjects.Enumerate(pop)
	if err != nil {
		return nil, err
	}

	// The declared opt-outs enter before the walk: an entry whose
	// repository has since founded its chain then meets a check that
	// ran clean, which is what makes the stale report a removal
	// condition rather than a guess.
	for _, e := range cp.Exceptions {
		j.Except(
			report.Declared(org+"/"+*e.Repo, assertionUnactivated, "policy chains.exceptions: "+*e.Reason),
		)
	}

	w := &chainsWalk{org: org, git: git, cv: cv, branches: branches, j: j, log: log}

	for _, repo := range repos {
		if err := w.repo(ctx, repo); err != nil {
			return nil, err
		}
	}

	facts := append(append([]report.Fact{}, runFacts...),
		report.Fact{Name: "chainsVerified", Value: strconv.Itoa(w.verified)},
		report.Fact{Name: "links", Value: strconv.Itoa(w.links)})
	facts = append(facts, fetchFacts(git)...)

	return report.Seal("assert chains", pop.Subject(), pop.Population(ChainsSubjects.track), j,
		report.NoCanary(), report.NoJudgedSet(), facts...), nil
}

type chainsWalk struct {
	org      string
	git      GitReader
	cv       ChainVerifier
	branches []policy.ProtectedBranch
	j        *report.Journal
	log      Logf
	verified int
	links    int
}

func (w *chainsWalk) repo(ctx context.Context, repo string) error {
	for i := range w.branches {
		b := &w.branches[i]

		// An absent ledger and one with no link on it found a chain alike:
		// neither does.
		notes, _, err := w.git.ChainNotes(ctx, w.org, repo, *b.NotesRef)
		if err != nil {
			return fmt.Errorf("assert: chain notes of %s/%s: %w", w.org, repo, err)
		}

		w.branch(ctx, repo, b, notes)
	}

	return nil
}

// branch judges one repository's chain on one protected branch, against
// that branch's own ledger. Whatever it finds is a verdict on the
// repository, never a walk that could not run.
func (w *chainsWalk) branch(ctx context.Context, repo string, b *policy.ProtectedBranch, notes []chain.Noted) {
	subject := w.org + "/" + repo

	isFounded, err := founded(notes)
	if err != nil {
		w.j.Check(subject, assertionChains).Diverged(b.Ref() + ": " + err.Error())

		return
	}

	if c := w.j.Check(subject, assertionUnactivated); !isFounded {
		c.Diverged(b.Ref() + ": no chain founded — an unactivated repository is silent by construction, not clean (#266)")

		return
	}

	links, err := w.cv.Verify(ctx, w.org, repo, b)
	if c := w.j.Check(subject, assertionChains); err != nil {
		c.Diverged(b.Ref() + ": " + err.Error())

		return
	}

	w.verified++
	w.links += links
	w.log("assert: chains: %s %s: %d link(s) verified", subject, b.Ref(), links)
}

// founded reports whether a ledger carries at least one link, through
// the one reader of a note, so scaffolding never counts as a founded
// chain. A malformed link met before any sound one is an error: the
// ledger claims a chain, and whether it holds one cannot be said.
func founded(notes []chain.Noted) (bool, error) {
	for _, n := range notes {
		_, isLink, err := chain.Read(n.Note)
		if err != nil {
			return false, fmt.Errorf("the note on %s: %w", n.Rev, err)
		}

		if isLink {
			return true, nil
		}
	}

	return false, nil
}
