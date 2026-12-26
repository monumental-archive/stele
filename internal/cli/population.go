// `derive population` (stele#388): the population stele computes,
// printed, so no caller keeps a second implementation of how a roster
// is read. The set comes from population.Resolve — the one door every
// assert target enumerates through — and is printed as the set
// returned it; nothing here re-reads the declaration.
//
// With --repo and --tracks it answers the one question a single
// repository's caller asks: is this repository a member, and do the
// tracks it states equal the ones the roster declares for it.

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/level"
	"github.com/monumental-archive/stele/internal/population"
)

// derivePopulation is the mode name.
const derivePopulation = "population"

// populationArgs is everything `derive population` reads.
type populationArgs struct {
	policy command.PolicyFlag
	org    string
	repo   string
	tracks string
	out    string
}

// parsePopulationArgs reads the flag surface.
func parsePopulationArgs(e *deriveEnv, args []string) (*populationArgs, error) {
	pa := &populationArgs{}

	flags := flag.NewFlagSet("stele derive population", flag.ContinueOnError)
	pa.policy.Register(flags, " (required)")
	flags.StringVar(&pa.org, "org", "", "organisation whose population is printed (this or --repo)")
	flags.StringVar(&pa.repo, "repo", "",
		"owner/name to ask about: is it a member, and do --tracks equal its declared tracks (this or --org)")
	flags.StringVar(&pa.tracks, "tracks", "",
		"whitespace- or comma-separated tracks the caller states for --repo")
	flags.StringVar(&pa.out, "out", "", "file to write the document to; empty prints to stdout")

	if err := e.Parse(flags, args); err != nil {
		return nil, err
	}

	if err := pa.check(); err != nil {
		return nil, command.UsageOf(flags.Name(), err)
	}

	return pa, nil
}

// check refuses a run that does not state its inputs, or states two
// that contradict each other.
func (pa *populationArgs) check() error {
	switch {
	case pa.policy.Path == "":
		return errors.New("--policy is required")
	case pa.org == "" && pa.repo == "":
		return errors.New("--org or --repo is required")
	case pa.org != "" && pa.repo != "":
		return errors.New("--org and --repo are exclusive: one population, named once")
	case pa.repo != "" && !strings.Contains(pa.repo, "/"):
		return errors.New("--repo must be owner/name")
	case pa.org != "" && pa.tracks != "":
		return errors.New("--tracks is stated for one repository: it goes with --repo")
	}

	return nil
}

// runDerivePopulation resolves the population and prints it. It is
// refused when the roster and the listing disagree, or a single
// repository's question is; blind when the population could not be
// enumerated at all.
func runDerivePopulation(ctx context.Context, e *deriveEnv, pa *populationArgs) error {
	pol, err := pa.policy.Load()
	if err != nil {
		return command.UsageOf("stele derive population", err)
	}

	set, err := population.Resolve(ctx, population.Scope{Org: pa.org, Repo: pa.repo}, e.NewForge(), pol.Population)

	var disagree *population.ReconcileError

	switch {
	case errors.As(err, &disagree):
		if perr := printPopulation(e, pa.out, new(disagree.RefusedDocument())); perr != nil {
			return perr
		}

		return command.AsRefused(fmt.Errorf("derive population: %w", err))
	case err != nil:
		return command.AsBlind(fmt.Errorf("derive population: %w — the population could not be enumerated", err))
	}

	// A listing that came back with nobody in it is the degraded forge
	// (stele#69), not an organisation that owns nothing: printed as an
	// empty population it would read as a clean answer. A declared
	// population cannot reach here empty — the reconciliation refuses a
	// listing that does not show what the roster names.
	if len(set.Roster()) == 0 && len(set.UnexercisedRoster()) == 0 {
		return command.AsBlind(fmt.Errorf("derive population: the listing of %s holds no repository the population"+
			" admits — an empty answer is a blind read until shown otherwise", set.Subject()))
	}

	doc := set.Document()

	if pa.repo != "" {
		if err := askMembership(pa, set, pol.Population != nil); err != nil {
			return command.AsRefused(fmt.Errorf("derive population: %w", err))
		}
	} else if pol.Tags != nil {
		// The org form says which members carry a release tag; the
		// single-repository question does not ask it.
		if err := markReleaseTags(ctx, e, &doc, *pol.Tags.TagPattern); err != nil {
			return err
		}
	}

	return printPopulation(e, pa.out, &doc)
}

// markReleaseTags reads each member's tag refs through the session the
// tag audit reads through, and marks the members carrying a tag the
// policy's tags.tagPattern selects — the audit's own definition of a
// release tag, so the two cannot disagree about which repositories have
// released. A member whose tags cannot be read is CANNOT_JUDGE for the
// run, named, never "carries none".
func markReleaseTags(ctx context.Context, e *deriveEnv, doc *population.Document, pattern string) error {
	re, err := regexp.Compile(pattern)
	if err != nil {
		// Validated at policy load; reaching here is a loader defect.
		return command.AsUsage(fmt.Errorf("derive population: tags.tagPattern: %w", err))
	}

	log := command.NewLatch(e.Stderr)

	// Not shallow: git refuses a --depth fetch whose tag glob matches
	// nothing, so a shallow read would make every untagged member look
	// unreadable. Commits-only still brings down no tree.
	git := e.NewGitSession(gitfetch.Want{Tags: true}, log.Logf)
	if err := git.Check(ctx); err != nil {
		return command.AsBlind(fmt.Errorf("derive population: %w — release tags cannot be read", err))
	}
	defer command.CloseSession(git, e.Stderr)

	for i := range doc.Members {
		m := &doc.Members[i]

		refs, err := git.TagRefs(ctx, doc.Owner, m.Repo)
		if err != nil {
			return command.AsBlind(fmt.Errorf("derive population: the tags of %s/%s could not be read — "+
				"whether it has released is unknown, not no: %w", doc.Owner, m.Repo, err))
		}

		carries := slices.ContainsFunc(refs, func(r gitrepo.TagRef) bool { return re.MatchString(r.Name) })
		m.ReleaseTags = &carries
	}

	return log.Outcome(nil)
}

// askMembership answers the single-repository question: the repository
// is a member of the declared population, the caller stated tracks,
// and — where the roster names this member's tracks — the stated ones
// are exactly those. A roster that leaves the tracks to the default
// declares every track, present and future, so any stated set agrees
// with it: the caller narrows what it RUNS, never what is owed.
func askMembership(pa *populationArgs, set *population.Set, declared bool) error {
	_, name, _ := strings.Cut(pa.repo, "/")

	if declared && !set.Declared() {
		return fmt.Errorf("%s is not in the declared population — the organisation has not said it bears evidence,"+
			" and a repository nobody declared is asked nothing", pa.repo)
	}

	stated, err := statedTracks(pa.tracks)
	if err != nil {
		return err
	}

	m, _ := set.Member(name)

	if m.TracksDeclared && !slices.Equal(stated, m.Tracks) {
		return fmt.Errorf("%s states the tracks %v, but the roster declares %v — the roster is what the engine reads,"+
			" so one of them is wrong", pa.repo, stated, m.Tracks)
	}

	return nil
}

// statedTracks reads the caller's tracks into spec order, refusing
// none, an unknown name, or the same name twice.
func statedTracks(spec string) ([]string, error) {
	fields := strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
	if len(fields) == 0 {
		return nil, errors.New("no tracks stated — a caller that names no track has asked nothing to be judged")
	}

	seen := map[string]bool{}

	for _, f := range fields {
		if _, ok := level.TrackByName(f); !ok {
			return nil, fmt.Errorf("the stated track %q is no track this release judges", f)
		}

		if seen[f] {
			return nil, fmt.Errorf("the stated track %q is named twice", f)
		}

		seen[f] = true
	}

	var out []string

	for _, t := range level.Tracks() {
		if seen[t.Key()] {
			out = append(out, t.Key())
		}
	}

	return out, nil
}

// printPopulation writes the document where asked.
func printPopulation(e *deriveEnv, path string, doc *population.Document) error {
	out := &command.Latch{}

	if err := command.WriteJSONDoc(path, doc, e.Stdout, out); err != nil {
		return command.AsOutput(fmt.Errorf("derive population: %w", err))
	}

	return out.Outcome(nil)
}
