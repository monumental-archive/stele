// Package board publishes measured levels as a directory of cells,
// and owns the one rule about what may replace what.
//
// The rule is the judge's, not a workflow's (stele#135, stele#753): a
// cell says what the last run that measured it proved, and nothing
// else. A run that proved less because it could not see goes red. The
// canon carried the rule as a shell `if` between the judgment and the
// published state — which is a place the two can disagree.
//
// Three runs prove less than the cell they publish over held, or
// nothing at all, and merging them is how a board becomes unreadable:
//
//   - never judged, still not judgeable — a repository that publishes
//     nothing has no build level. That is a fact about it, not a
//     fault: grey publishes and nothing pages. An alarm here would
//     fire every week forever over repositories behaving exactly as
//     intended.
//   - judged before, and refuted now — the level fell because the
//     evidence says so. The lower level publishes, and that is the
//     board working.
//   - judged before, and not seen now — evidence went missing, a
//     credential narrowed, a forge read degraded. What the run did
//     prove publishes, grey where that is nothing, because a level
//     nobody proved today is not today's level. The run goes red,
//     because something that could be proven no longer can.
//
// A cell outside the population is another thing again and produces
// no file at all. Not grey, not red, not there — an org that declared
// a repository bears no build evidence is not owed a build badge for
// it, and a board carrying one would be publishing a number nobody
// measured.
package board

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/monumental-archive/stele/internal/level"
)

// dirPerm is the mode of a repository's directory. The documents
// themselves take os.CreateTemp's own 0600 and keep it through the
// rename — the mode this wants anyway, so nothing sets it twice.
const dirPerm = 0o750

// The cell layout. Two documents per cell, named for the track, under
// a directory named for the repository — the whole format, and the
// only thing about the board's shape that is code. WHICH repositories
// and tracks exist is the population's to say, never this file's.
const (
	reportSuffix = ".report.json"
	shieldSuffix = ".shield.json"
)

// Cell is one repository × track — the unit a board publishes.
type Cell struct {
	Repo  string
	Track level.Track
}

func (c Cell) String() string { return c.Repo + " " + c.Track.Key() }

// Outcome is what publishing one cell did. Four values, because the
// four are what a caller must be able to tell apart to decide whether
// anybody should be woken.
type Outcome string

// The four outcomes.
const (
	// Published: a measurement was written.
	Published Outcome = "published"
	// Unmeasured: nothing could be measured, and nothing ever was
	// here, so grey published. Information, never a finding.
	Unmeasured Outcome = "unmeasured"
	// Lowered: what was written says less than the cell held, and it was
	// lack of sight that lowered it, not evidence. The caller must go red
	// — this is the one outcome worth waking anyone for.
	Lowered Outcome = "lowered"
	// Removed: a cell the population no longer holds, deleted.
	Removed Outcome = "removed"
)

// Board is a published board rooted at Dir.
type Board struct {
	Dir string
}

// Publish writes one cell's judgment, and says how it stands to what
// the cell held.
//
// The answer reads the board's own prior state rather than anything the
// caller passes in, so a caller cannot get it wrong by forgetting to
// ask.
func (b Board) Publish(c Cell, a *level.Assessment) (Outcome, error) {
	held, found, err := b.prior(c)
	if err != nil && !a.Shield().Measured() {
		return "", err
	}

	if err := b.write(c, a); err != nil {
		return "", err
	}

	switch {
	case found && lowered(&held, a):
		return Lowered, nil
	case a.Shield().Measured():
		return Published, nil
	default:
		return Unmeasured, nil
	}
}

// lowered reports whether a says less than a cell that held this shield,
// for want of sight. A judgment that established nothing says less than
// any that did, a level of zero and a shield nobody can read included.
// One with a level is held against what the evidence it found allows: the
// level the cell held, or the one below the first that a contradicts. A
// shield that names no level held none that this one could be below.
func lowered(held *level.Shield, a *level.Assessment) bool {
	if !a.Shield().Measured() {
		return held.Measured()
	}

	allowed, _ := held.Level()
	if n, contradicted := a.Contradicted(); contradicted {
		allowed = min(allowed, n-1)
	}

	return a.Supports() < allowed
}

// Prune removes every cell the board holds that keep does not name,
// SPARING the repositories this run could not look at, and returns
// what it removed.
//
// A board is derived state whole: it is this engine's own output and
// nothing else writes it, so a cell left behind after the population
// stopped holding it is not history worth keeping — it is a published
// level for a repository and track nobody measured this run, which is
// the exact lie the population declaration exists to end. Removals
// are returned so the caller can name each one: a board that quietly
// shrank is a board whose reader cannot tell deletion from absence.
//
// Spare is the other half of that sentence and the two must never
// merge. "The population no longer holds this" is a removal; "this
// run was never going to see it" is a repository whose cells are still
// what the last run that looked at it found. Deleting the second would
// let a narrowed enumeration erase a level somebody proved, with no run
// red over it, since a deleted cell is a cell no reader can find.
//
// Only the cell layout is touched. A file the board did not write is
// not the board's to delete.
func (b Board) Prune(keep []Cell, spare []string) ([]Cell, error) {
	return b.prune(keep, func(repo string) bool { return !slices.Contains(spare, repo) })
}

// PruneRepo removes the cells ONE repository holds that keep does not
// name, and touches no other repository's cells at all.
//
// Its own door beside Prune because it answers a different question. A
// run that judged an organisation answered for every cell on the
// board, so a cell it did not name is a cell the population no longer
// holds. A run that judged ONE repository answered for that
// repository and said nothing whatever about anybody else's — and
// "said nothing" must not publish as "removed", which is what a
// whole-board prune would make it. That is the difference between a
// board another run maintains and a board this run just emptied.
func (b Board) PruneRepo(repo string, keep []Cell) ([]Cell, error) {
	return b.prune(keep, func(name string) bool { return name == repo })
}

// prune is the one walk both doors share, so the two can differ in
// which repositories they answer for and in nothing else.
func (b Board) prune(keep []Cell, mine func(repo string) bool) ([]Cell, error) {
	held, err := b.cells()
	if err != nil {
		return nil, err
	}

	var removed []Cell

	for _, c := range held {
		if !mine(c.Repo) || slices.ContainsFunc(keep, func(k Cell) bool { return k == c }) {
			continue
		}

		for _, path := range []string{b.reportPath(c), b.shieldPath(c)} {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("board: removing %s: %w", c, err)
			}
		}

		removed = append(removed, c)
	}

	return removed, b.tidy(mine)
}

// prior is the shield this cell holds, and whether it holds one. A
// document that opens and does not read is the zero shield: it counts as
// measured and names no level, because what stood there is unknown.
func (b Board) prior(c Cell) (level.Shield, bool, error) {
	f, err := os.OpenInRoot(b.Dir, c.shieldName())

	switch {
	case errors.Is(err, os.ErrNotExist):
		return level.Shield{}, false, nil
	case err != nil:
		//mutants:equivalent return_bool_literal 3 false true the zero shield beside an error lowers no level
		return level.Shield{}, false, fmt.Errorf("board: reading %s: %w", c, err)
	}

	return readShield(f), true, nil
}

// readShield reads an opened shield and closes it. One that does not
// read is the zero shield.
func readShield(f *os.File) level.Shield {
	raw, unread := io.ReadAll(f)
	unclosed := f.Close()

	shield, undecoded := level.DecodeShield(raw)
	if errors.Join(unread, unclosed, undecoded) != nil {
		return level.Shield{}
	}

	return *shield
}

// write puts both documents down together. They are two renders of
// one seal, so a run that wrote the report and failed on the shield
// would leave a board saying two different things about one cell —
// the report lands only once the shield beside it has.
func (b Board) write(c Cell, a *level.Assessment) error {
	if err := os.MkdirAll(filepath.Join(b.Dir, c.Repo), dirPerm); err != nil {
		return fmt.Errorf("board: %s: %w", c, err)
	}

	shield, err := staged(b.shieldPath(c), a.Shield().Encode)
	if err != nil {
		return fmt.Errorf("board: %s: %w", c, err)
	}

	report, err := staged(b.reportPath(c), a.Report().Encode)
	if err != nil {
		_ = os.Remove(shield) //nolint:errcheck // the encode error is the one that matters

		return fmt.Errorf("board: %s: %w", c, err)
	}

	for _, s := range []struct{ tmp, final string }{
		{shield, b.shieldPath(c)}, {report, b.reportPath(c)},
	} {
		if err := os.Rename(s.tmp, s.final); err != nil {
			return fmt.Errorf("board: %s: %w", c, err)
		}
	}

	return nil
}

// staged encodes into a sibling temporary file and returns its path.
// A document is renamed into place only once it is whole: a board is
// read by other tools, and a half-written report is a document that
// parses as something it is not.
func staged(final string, encode func(io.Writer) error) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(final), "."+filepath.Base(final)+".")
	if err != nil {
		return "", fmt.Errorf("staging %s: %w", final, err)
	}

	if err := encode(f); err != nil {
		_ = f.Close()           //nolint:errcheck // the encode error is the one that matters
		_ = os.Remove(f.Name()) //nolint:errcheck // best-effort cleanup of a doomed temp file

		return "", err
	}

	if err := f.Close(); err != nil {
		_ = os.Remove(f.Name()) //nolint:errcheck // best-effort cleanup of a doomed temp file

		return "", fmt.Errorf("staging %s: %w", final, err)
	}

	return f.Name(), nil
}

// cells reads what the board currently holds, by the layout alone: a
// cell is a repository × track carrying a report.
func (b Board) cells() ([]Cell, error) {
	return b.cellsWith(reportSuffix)
}

// cellsWith reads the cells carrying a document under any of the
// given suffixes — the one reader of the layout, whichever document a
// caller keys a cell by.
func (b Board) cellsWith(suffixes ...string) ([]Cell, error) {
	repos, err := os.ReadDir(b.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, fmt.Errorf("board: reading %s: %w", b.Dir, err)
	}

	var out []Cell

	for _, repo := range repos {
		if !repo.IsDir() {
			continue
		}

		files, rerr := os.ReadDir(filepath.Join(b.Dir, repo.Name()))
		if rerr != nil {
			return nil, fmt.Errorf("board: reading %s: %w", repo.Name(), rerr)
		}

		for _, f := range files {
			name, ok := cutAnySuffix(f.Name(), suffixes)
			if !ok {
				continue
			}

			// A track this release does not judge is not a cell this
			// release may delete: the board may have been written by a
			// stele that judges more than this one does, and pruning
			// what we cannot name would silently narrow somebody's
			// board to our own vocabulary.
			t, known := level.TrackByName(name)
			if c := (Cell{Repo: repo.Name(), Track: t}); known && !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}

	return out, nil
}

// cutAnySuffix strips the first of suffixes name ends with.
func cutAnySuffix(name string, suffixes []string) (string, bool) {
	for _, s := range suffixes {
		if base, ok := strings.CutSuffix(name, s); ok {
			return base, true
		}
	}

	return "", false
}

// tidy removes repository directories the prune emptied. An empty
// directory is not a cell, and leaving one behind names a repository
// the board no longer says anything about.
//
// Bounded by the same predicate the prune ran under: a directory this
// run did not answer for is not this run's to remove, however empty
// another run left it.
func (b Board) tidy(mine func(repo string) bool) error {
	repos, err := os.ReadDir(b.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("board: reading %s: %w", b.Dir, err)
	}

	for _, repo := range repos {
		if !repo.IsDir() || !mine(repo.Name()) {
			continue
		}

		dir := filepath.Join(b.Dir, repo.Name())

		entries, rerr := os.ReadDir(dir)
		if rerr != nil {
			return fmt.Errorf("board: reading %s: %w", repo.Name(), rerr)
		}

		if len(entries) > 0 {
			continue
		}

		if err := os.Remove(dir); err != nil {
			return fmt.Errorf("board: removing %s: %w", repo.Name(), err)
		}
	}

	return nil
}

// reportName and shieldName are where a cell's two documents are inside
// a board's directory.
func (c Cell) reportName() string { return filepath.Join(c.Repo, c.Track.Key()+reportSuffix) }

func (c Cell) shieldName() string { return filepath.Join(c.Repo, c.Track.Key()+shieldSuffix) }

func (b Board) reportPath(c Cell) string {
	return filepath.Join(b.Dir, c.reportName())
}

func (b Board) shieldPath(c Cell) string {
	return filepath.Join(b.Dir, c.shieldName())
}
