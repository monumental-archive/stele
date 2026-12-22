// The chain-coverage audit (stele#94): for every repository in the
// population, either a founded source chain verifies end to end over
// every protected branch, or the repository is a DECLARED exception.
// An unactivated repository with no declared exception is a finding
// (the #266 rule): the population is enumerated, never the enrolled
// set, because an unactivated repo is silent by construction — the
// same defect as a release shipping without its SBOM with every
// board green.
//
// Absence is judged HERE, before the engine: a repository with no
// link-shaped notes is unactivated, and handing it to the chain walk
// would refuse it as an evidence failure — the wrong verdict for
// absence. A FOUNDED chain that fails to verify is never excusable:
// the declared exceptions carry the unactivated assertion alone, so
// an opt-out can only ever excuse absence, structurally.
//
// The walk needs git and fetches what it reads itself (stele#384): the
// notes ref, the branch tips and every note come from one fetch per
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

	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/population"
	"github.com/monumental-archive/stele/internal/report"
)

// ChainVerifier proves one repository's chain over one branch ref —
// the trust boundary behind a seam. The CLI binds verify.Chain over
// the fetched history; tests script it.
type ChainVerifier interface {
	// Verify walks and cryptographically verifies the chain, returning
	// the number of links it proved.
	Verify(ctx context.Context, owner, repo, ref string) (int, error)
}

// assertionUnactivated is the one assertion a declared chains
// exception may excuse. Chain-defect findings carry a different
// assertion, so a founded-but-broken chain can never be opted out.
const assertionUnactivated = "unactivated"

// Chains walks the population and seals the coverage verdict.
// notesRef and refs come from the policy's source section —
// the ONE declaration of where the ledger lives and which branches
// it covers; restating them here would be a second source of truth.
// runFacts are the caller's facts about the run itself — the trust
// material it held, which the walk cannot know.
func Chains(
	ctx context.Context, pol *Policy, pop *population.Set, git GitReader, cv ChainVerifier,
	notesRef string, refs []string, j *report.Journal, log Logf, runFacts ...report.Fact,
) (*report.Report, error) {
	cp := pol.Chains
	if cp == nil {
		return nil, errors.New("assert: the policy declares no chains section")
	}

	if notesRef == "" || len(refs) == 0 {
		return nil, errors.New("assert: chains needs the source notes ref and at least one protected branch")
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

	w := &chainsWalk{org: org, git: git, cv: cv, notesRef: notesRef, refs: refs, j: j, log: log}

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
	notesRef string
	refs     []string
	j        *report.Journal
	log      Logf
	verified int
	links    int
}

func (w *chainsWalk) repo(ctx context.Context, repo string) error {
	subject := w.org + "/" + repo

	founded, err := w.founded(ctx, repo)
	if err != nil {
		return fmt.Errorf("assert: chain notes of %s: %w", subject, err)
	}

	if c := w.j.Check(subject, assertionUnactivated); !founded {
		c.Diverged("no chain founded — an unactivated repository is silent by construction, not clean (#266)")

		return nil
	}

	for _, ref := range w.refs {
		links, verr := w.cv.Verify(ctx, w.org, repo, ref)
		if c := w.j.Check(subject, "chains"); verr != nil {
			c.Diverged(ref + ": " + verr.Error())

			continue
		}

		w.verified++
		w.links += links
		w.log("assert: chains: %s %s: %d link(s) verified", subject, ref, links)
	}

	return nil
}

// founded reports whether the repository carries at least one
// link-shaped note — the same shape test the tag audit applies, so
// scaffolding notes never count as a founded chain.
func (w *chainsWalk) founded(ctx context.Context, repo string) (bool, error) {
	notes, found, err := w.git.ChainNotes(ctx, w.org, repo, w.notesRef)
	if err != nil || !found {
		return false, err
	}

	for _, n := range notes {
		link, derr := jsonx.DecodeForeign[linkNote](n.Note)
		if derr != nil || link.Version == nil || link.Provenance == nil {
			continue // scaffolding, not a link
		}

		return true, nil
	}

	return false, nil
}
