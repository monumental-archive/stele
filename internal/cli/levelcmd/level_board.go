// The board form: every track at once, published as files.
//
// It exists because the canon's cron carried the loop AND the publish
// rule as workflow bash — enumerate the org, iterate repo × track,
// and decide by shell `if` what a run that could not judge does to a
// level somebody proved. That `if` sits between the
// judgment and the published state, which is a place the two can
// disagree; the rule is the judge's (stele#152, stele#135) and it
// lives in internal/board now.
//
// TWO SCOPES, one form. `--org <org>` publishes the organisation's
// whole board. `--repo <owner>/<name>` publishes ONE repository's own
// cells (stele#252): it enumerates nothing, reconciles nothing, and
// touches no other repository's cells — so a repository can publish
// its own levels with a credential over itself, which is all a
// repository judging itself ever needed. The org form is unchanged by
// its arrival, and neither form learns anything about levels the
// other does not.
//
// What this file does is fetching and reporting. It measures each
// cell through exactly the same path the single-cell form uses, so a
// board can never say something `stele level build --repo …` would
// not, and it enumerates through internal/population alone, so a cell
// nobody declared is not a cell.

package levelcmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/monumental-archive/stele/internal/board"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/gitfetch"
	"github.com/monumental-archive/stele/internal/level"
	"github.com/monumental-archive/stele/internal/population"
)

// boardArgs is the board form's input. Exactly one of org and repo is
// set; owner and name are the resolved coordinates both scopes
// measure through, so nothing below asks which scope it is in to find
// out who it is looking at.
type boardArgs struct {
	org         string
	repo        string
	owner, name string
	outDir      string
	published   string
	policy      command.PolicyFlag
	ref         string
	notesRef    string
	root        command.RootFlags
}

// plan is what one run answers for: the cells it measures, and the
// population members it could not look at.
//
// The second list is not a smaller version of the first. A cell in
// `cells` gets measured, and what was measured is published;
// a repository in `unlooked` gets nothing done to it at all, INCLUDING
// not being pruned — its published cells are still what the last run
// that looked at it found, and a run that could not see a
// repository has no standing to delete what a run that could see it
// wrote.
type plan struct {
	cells    []board.Cell
	unlooked []string
	// set is the resolved population the cells came out of, asked
	// again per cell for where that repository publishes — the one
	// enumeration, consulted twice rather than run twice.
	set *population.Set
}

// hasSource reports whether the run measures any source cell — the
// one track that reads git.
func (p plan) hasSource() bool {
	for _, c := range p.cells {
		if c.Track == level.TrackSource {
			return true
		}
	}

	return false
}

// boardName is the board form's command name, which its refusals say.
const boardName = "stele level"

// levelBoard measures every cell the population holds and publishes
// it under --out-dir.
func levelBoard(ctx context.Context, e *levelEnv, args []string) error {
	opts, err := parseBoardArgs(e, args)
	if err != nil {
		return err
	}

	out := e.Progress(false)
	forge := e.NewForge()

	p, err := opts.plan(ctx, forge, out)
	if err != nil {
		return err
	}

	// One session for the run, reading the source cells' history: each
	// repository fetched once, and the whole of it removed at the end
	// (stele#384). A run with a source cell and no usable git refuses
	// before it measures anything.
	git := e.NewGitSession(gitfetch.Want{Branches: []string{opts.ref}, NotesRefs: []string{opts.notesRef}}, out.Logf)
	if p.hasSource() {
		if err = git.Check(ctx); err != nil {
			return command.UsageOf(boardName, err)
		}
	}
	defer command.CloseSession(git, e.Stderr)

	b := board.Board{Dir: opts.outDir}

	lowered, err := opts.publish(ctx, e, b, p, forge, git, out)
	if err != nil {
		return err
	}

	drift, err := opts.compare(b, lowered, out)
	if err != nil {
		return err
	}

	if out.Err != nil {
		return command.AsOutput(out.Err)
	}

	return boardVerdict(lowered, drift)
}

// seed fills --out-dir from the published board, when the run was given
// one, so each cell is held against what was published: one that says
// less because this run could not see is known for that, rather than for
// a cell nobody had judged.
func (opts *boardArgs) seed(b board.Board) error {
	if opts.published == "" {
		return nil
	}

	err := b.Seed(board.Board{Dir: opts.published})

	switch {
	case err == nil:
		return nil
	case errors.Is(err, board.ErrNotEmpty):
		return command.UsageOf(boardName, err)
	default:
		return command.AsOutput(fmt.Errorf("%s: %w", boardName, err))
	}
}

// publish brings the board at b to what this run answers for: seeded,
// each cell measured and published before the next is measured, and
// pruned. It returns the cells that say less than they did because this
// run could not see.
func (opts *boardArgs) publish(
	ctx context.Context, e *levelEnv, b board.Board, p plan, forge gh.Forge, git *gitfetch.Session, out *command.Latch,
) ([]board.Cell, error) {
	if err := opts.seed(b); err != nil {
		return nil, err
	}

	var lowered []board.Cell

	for _, c := range p.cells {
		assessment := opts.measure(ctx, e, c, p, forge, git, out)

		// What an interrupted run could not read is not evidence, so
		// the cell it was measuring is not published, nor any after it.
		if err := command.Interrupted(ctx); err != nil {
			return nil, err
		}

		outcome, err := b.Publish(c, assessment)
		if err != nil {
			return nil, command.AsOutput(err)
		}

		//mutants:equivalent conditional_binary 6 == <= every other outcome sorts after it
		if outcome == board.Lowered {
			lowered = append(lowered, c)
		}

		out.Logf("level: %s: %s", c, outcome)
	}

	if err := opts.prune(b, p, out); err != nil {
		return nil, err
	}

	return lowered, nil
}

// compare holds the measured board against the published one, when
// the run was given one, naming every cell that drifts. It returns
// them. A lowered cell is not one: the run could not see it, so it has
// nothing to hold against what was published, and it has been named.
func (opts *boardArgs) compare(b board.Board, lowered []board.Cell, out *command.Latch) ([]board.Drift, error) {
	if opts.published == "" {
		return nil, nil
	}

	drift, err := b.Compare(board.Board{Dir: opts.published})
	if err != nil {
		return nil, command.AsOutput(fmt.Errorf("level: %w", err))
	}

	drift = slices.DeleteFunc(drift, func(d board.Drift) bool { return slices.Contains(lowered, d.Cell) })

	for _, d := range drift {
		out.Logf("level: drift: %s", d)
	}

	return drift, nil
}

// boardVerdict fails over the states worth waking anyone for. A grey
// cell is NOT one: a repository that publishes nothing has no build
// level, that is a fact about it rather than a fault, and a run that
// went red over it would fire every week forever until the board was
// something nobody read.
//
// A lowered cell outranks drift, as CANNOT_JUDGE outranks FAIL
// everywhere: a run that could not see part of what it judged has not
// judged it, whatever else it found. Both are still named.
func boardVerdict(lowered []board.Cell, drift []board.Drift) error {
	var drifted, unjudged error

	if len(drift) > 0 {
		drifted = command.AsRefused(fmt.Errorf(
			"%s: %d cell(s) on the published board disagree with the measurement", boardName, len(drift),
		))
	}

	if len(lowered) > 0 {
		unjudged = command.AsBlind(fmt.Errorf(
			"%s: %d cell(s) say less than they did because this run could not see;"+
				" the board holds what it measured — investigate", boardName, len(lowered),
		))
	}

	return errors.Join(drifted, unjudged)
}

// plan enumerates what this run answers for, through the population
// component and nothing else.
func (opts *boardArgs) plan(ctx context.Context, forge gh.Forge, out *command.Latch) (plan, error) {
	var declared *population.Declaration

	if opts.policy.Path != "" {
		doc, err := opts.policy.Load()
		if err != nil {
			// This call site's verb, on the one line the cause reaches:
			// the loader names none, and a board that refused before it
			// planned publishes no document to carry one.
			return plan{}, command.AsBlind(fmt.Errorf("level: %w", err))
		}

		declared = doc.Population
	}

	pop, err := population.Resolve(ctx, population.Scope{Org: opts.org, Repo: opts.repo}, forge, declared)
	if err != nil {
		return plan{}, command.AsBlind(fmt.Errorf("level: the population could not be enumerated: %w", err))
	}

	grid := pop.Grid()

	cells := make([]board.Cell, 0, len(grid))
	for _, m := range grid {
		cells = append(cells, board.Cell{Repo: m.Repo, Track: m.Track})
	}

	p := plan{cells: cells, unlooked: pop.UnexercisedRoster(), set: pop}

	for _, name := range p.unlooked {
		out.Logf("level: %s: not looked at — outside the declared enumeration coverage;"+
			" its published cells stand", name)
	}

	if len(cells) == 0 {
		return p, opts.empty(out)
	}

	return p, nil
}

// empty decides what an empty grid means, which depends entirely on
// which question was asked.
//
// Over an ORGANISATION it ends the run: a walk over nobody has
// measured nothing, and a board that quietly became empty is
// indistinguishable from an org that lost every repository.
//
// Over ONE REPOSITORY it is the declaration working. A repository
// declared to bear evidence on no track owes no cell, and the only
// way to reach this point is a policy that said so in as many words —
// so the run publishes nothing, removes any cell that declaration
// used to hold, and exits clean. An exclusion produces nothing: no
// finding, no count, no cell, and no exit code either.
func (opts *boardArgs) empty(out *command.Latch) error {
	if opts.repo != "" {
		out.Logf("level: %s bears evidence on no track — nothing to publish", opts.repo)

		return nil
	}

	return command.AsBlind(fmt.Errorf(
		"level: %s's population holds no cell — a board over nobody publishes nothing", opts.org,
	))
}

// measure judges one cell through the single-cell path, so the board
// and `stele level <track> --repo …` cannot answer differently.
func (opts *boardArgs) measure(
	ctx context.Context, e *levelEnv, c board.Cell, p plan, forge gh.Forge, git *gitfetch.Session, out *command.Latch,
) *level.Assessment {
	la := &levelArgs{
		track:    c.Track,
		owner:    opts.owner,
		name:     c.Repo,
		ref:      opts.ref,
		notesRef: opts.notesRef,
		root:     opts.root,
		surfaces: p.set.Surfaces(c.Repo),
		git:      git,
	}

	return level.Assess(c.Track, la.gather(ctx, e, forge, out))
}

// prune drops cells the population no longer holds, naming each: a
// board that quietly shrank is one whose reader cannot tell a
// deletion from an absence.
//
// Which cells are even eligible is the scope's answer, not this
// function's. A run over one repository may remove that repository's
// cells and no others — every other cell on the board belongs to a
// run this one knows nothing about — and a run over an organisation
// spares the members it could not look at, for the same reason at a
// different grain.
func (opts *boardArgs) prune(b board.Board, p plan, out *command.Latch) error {
	removed, err := opts.removals(b, p)
	if err != nil {
		return command.AsOutput(fmt.Errorf("level: %w", err))
	}

	for _, c := range removed {
		out.Logf("level: %s: %s (outside the declared population)", c, board.Removed)
	}

	return nil
}

func (opts *boardArgs) removals(b board.Board, p plan) ([]board.Cell, error) {
	if opts.repo != "" {
		return b.PruneRepo(opts.name, p.cells)
	}

	return b.Prune(p.cells, p.unlooked)
}

// parseBoardArgs parses the board form's flags and refuses a run that
// names no one population or nowhere to publish it.
func parseBoardArgs(e *levelEnv, args []string) (*boardArgs, error) {
	opts := &boardArgs{}

	fs := flag.NewFlagSet(boardName, flag.ContinueOnError)
	fs.StringVar(&opts.org, "org", "", "organisation whose repositories to measure (this or --repo)")
	fs.StringVar(&opts.repo, "repo", "",
		"owner/repo whose own cells to publish, enumerating nothing (this or --org)")
	fs.StringVar(&opts.outDir, "out-dir", "",
		"publish every cell here as <repo>/<track>.report.json and <repo>/<track>.shield.json")
	fs.StringVar(&opts.published, "published", "",
		"the board as published: --out-dir (which must be empty) is seeded from it, measured over, and "+
			"compared with it, every differing cell a finding")
	opts.policy.Register(fs,
		", whose declared population scopes the board (membership only: no declaration reaches a verdict)")
	fs.StringVar(&opts.ref, "ref", defaultBranch, "fully qualified branch ref to measure")
	fs.StringVar(&opts.notesRef, "notes-ref", defaultNotesRef, "fully qualified notes ref carrying the source chain")
	opts.root.Register(fs)

	if err := e.Parse(fs, args); err != nil {
		return nil, err
	}

	switch {
	case opts.org != "" && opts.repo != "":
		// Two populations is two questions; answering one and
		// labelling it the other is how a measurement stops meaning
		// anything. The single-cell form refuses the same pair.
		return nil, command.UsageOf(fs.Name(), errors.New("--repo and --org name two different populations — choose one"))
	//mutants:equivalent logical_binary 7 && == the case above took a run that names both
	case opts.org == "" && opts.repo == "":
		return nil, command.UsageOf(fs.Name(), errors.New("--out-dir publishes a board, so --org or --repo is required"))
	case opts.outDir == "":
		// The track-less form measures every track, and there is
		// nowhere but a directory to put the answer: one document per
		// cell is the format, and there is no combined one.
		return nil, command.UsageOf(fs.Name(), errors.New(levelCommand(e).Required()+"\n"+
			boardName+": or --out-dir <dir> to publish every track as its own document"))
	case opts.published != "" && samePath(opts.published, opts.outDir):
		return nil, command.UsageOf(fs.Name(), errors.New(
			"--published and --out-dir are one directory — a board compared with itself never drifts",
		))
	case opts.repo == "":
		opts.owner = opts.org

		return opts, nil
	}

	repo, err := repoFlag(opts.repo)
	if err != nil {
		return nil, command.UsageOf(fs.Name(), err)
	}

	opts.owner, opts.name = repo.Owner, repo.Name

	return opts, nil
}

// samePath reports whether two paths name one directory, by their
// cleaned absolute spelling.
func samePath(a, b string) bool {
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)

	return errA == nil && errB == nil && absA == absB
}
