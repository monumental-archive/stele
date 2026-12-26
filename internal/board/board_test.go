// The publish rule's guard branches, one row each. This is the code
// that decides whether a run which could not judge is allowed to
// erase a level somebody proved — the branch that fires only in a
// degraded state, and the one that looks exactly like success when it
// is wrong.

package board_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/board"
	"github.com/monumental-archive/stele/internal/level"
)

// epoch is a fixed stamp: a judgment's clock is an input, never a
// reason for a test to differ from itself.
var epoch = time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)

// found is an assessment of the rungs run records.
func found(t *testing.T, track level.Track, run func(*level.Ladder)) *level.Assessment {
	t.Helper()

	lad := level.NewLadder(track)
	run(lad)

	return level.Seal(track, lad, &level.Inputs{
		Subject: "acme/widget", InScope: 1, Determined: 1,
		PopulationDetail: "repositories with a determinable ladder", Now: epoch,
	})
}

// measured is an assessment whose shield carries a level: the source
// track holds L1 for any repository with a branch under a chain, and
// what matters here is only that the shield is not grey.
func measured(t *testing.T, track level.Track) *level.Assessment {
	t.Helper()

	a := found(t, track, func(l *level.Ladder) { l.Hold(1, "the fixture establishes this rung") })
	if !a.Shield().Measured() {
		t.Fatalf("the fixture is not measured: %s", a.Shield().Message)
	}

	return a
}

// blind is an assessment that could establish nothing — the shield a
// run publishes when it could not see.
func blind(t *testing.T, track level.Track) *level.Assessment {
	t.Helper()

	lad := level.NewLadder(track)
	lad.Blind(1, "the fixture could not see")

	a := level.Seal(track, lad, &level.Inputs{
		Subject: "acme/widget", InScope: 1, Determined: 0,
		PopulationDetail: "repositories with a determinable ladder", Now: epoch,
	})

	if a.Shield().Measured() {
		t.Fatalf("the fixture is measured: %s", a.Shield().Message)
	}

	return a
}

func cell() board.Cell { return board.Cell{Repo: "widget", Track: level.TrackSource} }

// docs are one cell's two documents, by the layout alone — spelled
// out here rather than asked of the package, so the format itself is
// under test and not merely self-consistent.
type docs struct{ report, shield string }

func paths(dir string, c board.Cell) docs {
	base := filepath.Join(dir, c.Repo, c.Track.Key())

	return docs{report: base + ".report.json", shield: base + ".shield.json"}
}

func read(t *testing.T, path string) string {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}

	return string(b)
}

// TestPublishRule is the whole rule as a table (stele#135, stele#753):
// the cell is the run's own whatever it held, and the caller is told
// whether it says less for want of sight.
func TestPublishRule(t *testing.T) {
	t.Parallel()

	const (
		grey  = `{"schemaVersion":1,"label":"SLSA Source","message":"unmeasured","color":"lightgrey"}`
		later = `{"schemaVersion":1,"unknownField":"from a later stele"}`
	)

	shield := func(message string) string {
		return `{"schemaVersion":1,"label":"SLSA Source","message":"` + message + `","color":"brightgreen"}`
	}
	unseen := func(l *level.Ladder) { l.Blind(1, "r") }
	one := func(l *level.Ladder) { l.Hold(1, "r"); l.Blind(2, "r") }

	for _, tc := range []struct {
		name string
		// prior is the shield already published at the cell, or "" for a
		// cell nobody has published.
		prior string
		run   func(*level.Ladder)
		want  board.Outcome
		// reads is the message the cell's shield then carries.
		reads string
	}{
		{name: "a level onto absence", run: one, want: board.Published, reads: "L1"},
		{name: "a level onto grey", prior: grey, run: one, want: board.Published, reads: "L1"},
		{name: "the level that is published", prior: shield("L1"), run: one, want: board.Published, reads: "L1"},
		{
			name: "a higher level", prior: shield("L1"), want: board.Published, reads: "L2",
			run: func(l *level.Ladder) { l.Hold(1, "r"); l.Hold(2, "r"); l.Blind(3, "r") },
		},
		{name: "a level onto a shield that does not read", prior: later, run: one, want: board.Published, reads: "L1"},
		{name: "the next rung out of sight", prior: shield("L2"), run: one, want: board.Lowered, reads: "L1"},
		{
			name: "a rung out of sight below one that holds", prior: shield("L3"), want: board.Lowered, reads: "L1",
			run: func(l *level.Ladder) { l.Hold(1, "r"); l.Blind(2, "r"); l.Hold(3, "r") },
		},
		{
			// The refuted rung allows level two, and this run proved one.
			name: "a rung out of sight below one refuted", prior: shield("L3"), want: board.Lowered, reads: "L1",
			run: func(l *level.Ladder) { l.Hold(1, "r"); l.Blind(2, "r"); l.Refute(3, "r") },
		},
		{
			name: "the next rung refuted", prior: shield("L2"), want: board.Published, reads: "L1",
			run: func(l *level.Ladder) { l.Hold(1, "r"); l.Refute(2, "r") },
		},
		{
			name: "the next rung unclaimed", prior: shield("L2"), want: board.Published, reads: "L1",
			run: func(l *level.Ladder) { l.Hold(1, "r"); l.Unclaimed(2, "r") },
		},
		{
			name: "every level refuted", prior: shield("L2"), want: board.Published, reads: "L0",
			run: func(l *level.Ladder) { l.Refute(1, "r") },
		},
		// Nobody has judged the cell, and nobody can: nothing pages.
		{name: "grey onto absence", run: unseen, want: board.Unmeasured, reads: "unmeasured"},
		{name: "grey onto grey", prior: grey, run: unseen, want: board.Unmeasured, reads: "unmeasured"},
		{name: "grey onto a level", prior: shield("L2"), run: unseen, want: board.Lowered, reads: "unmeasured"},
		// A run looked, and found that no level holds. This one could not look.
		{name: "grey onto a measured zero", prior: shield("L0"), run: unseen, want: board.Lowered, reads: "unmeasured"},
		{name: "grey onto a draft level", prior: shield("L2 (draft)"), run: unseen, want: board.Lowered, reads: "unmeasured"},
		// What stood there is unknown, and it is gone.
		{name: "grey onto a shield that does not read", prior: later, run: unseen, want: board.Lowered, reads: "unmeasured"},
		{name: "grey onto what is no JSON", prior: "not json", run: unseen, want: board.Lowered, reads: "unmeasured"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			c := cell()
			at := paths(dir, c)

			seedPrior(t, at, tc.prior)

			a := found(t, c.Track, tc.run)

			got, err := board.Board{Dir: dir}.Publish(c, a)
			if err != nil || got != tc.want {
				t.Fatalf("Publish = %q, %v, want %q", got, err, tc.want)
			}

			var shield, report strings.Builder
			if err := errors.Join(a.Shield().Encode(&shield), a.Report().Encode(&report)); err != nil {
				t.Fatal(err)
			}

			if read(t, at.shield) != shield.String() || read(t, at.report) != report.String() {
				t.Errorf("the cell is not this run's own two documents:\n%s%s", read(t, at.shield), read(t, at.report))
			}

			if a.Shield().Message != tc.reads {
				t.Errorf("the cell reads %q, want %q", a.Shield().Message, tc.reads)
			}
		})
	}
}

// seedPrior puts a shield and a report at one cell, as a previous
// run's publish would have left them.
func seedPrior(t *testing.T, at docs, prior string) {
	t.Helper()

	if prior == "" {
		return
	}

	if err := os.MkdirAll(filepath.Dir(at.shield), 0o750); err != nil {
		t.Fatal(err)
	}

	for _, p := range []string{at.shield, at.report} {
		if err := os.WriteFile(p, []byte(prior), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestPublishWritesNothingHalfway: the cell's two documents are one
// seal, so a run that cannot finish leaves the previous state rather
// than a board saying two different things about one cell.
func TestPublishWritesNothingHalfway(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	c := cell()
	at := paths(dir, c)

	// A directory where the cell's documents belong: every write into
	// it fails, whatever the caller does.
	if err := os.MkdirAll(at.report, 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(at.shield, 0o750); err != nil {
		t.Fatal(err)
	}

	_, err := board.Board{Dir: dir}.Publish(c, measured(t, c.Track))
	if err == nil {
		t.Fatal("Publish reported success over a writer that cannot write")
	}

	if !strings.Contains(err.Error(), c.String()) {
		t.Fatalf("the failure does not name the cell: %v", err)
	}
}

// TestPublishRefusesAnUnreadablePrior: what opens in the shield's place
// and is no document cannot be published over, and the run says so.
func TestPublishRefusesAnUnreadablePrior(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	c := cell()
	at := paths(dir, c)

	// A directory in the shield's place: open succeeds, read does not.
	if err := os.MkdirAll(at.shield, 0o750); err != nil {
		t.Fatal(err)
	}

	got, err := board.Board{Dir: dir}.Publish(c, blind(t, c.Track))
	if err == nil || !strings.Contains(err.Error(), c.String()) || got != "" {
		t.Fatalf("Publish = %q, %v, want a refusal naming the cell", got, err)
	}
}

// TestBoardCannotBeBuilt: the degraded states the filesystem itself
// puts a board in, each named rather than swallowed.
func TestBoardCannotBeBuilt(t *testing.T) {
	t.Parallel()

	t.Run("a file where a repository's directory belongs", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		c := cell()

		if err := os.WriteFile(filepath.Join(dir, c.Repo), []byte("not a directory"), 0o600); err != nil {
			t.Fatal(err)
		}

		b := board.Board{Dir: dir}

		_, err := b.Publish(c, measured(t, c.Track))
		if err == nil || !strings.Contains(err.Error(), c.String()) {
			t.Fatalf("Publish = %v, want a refusal naming the cell", err)
		}
	})

	t.Run("a repository directory this process cannot read", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		c := cell()
		b := board.Board{Dir: dir}

		if _, err := b.Publish(c, measured(t, c.Track)); err != nil {
			t.Fatalf("Publish: %v", err)
		}

		repo := filepath.Join(dir, c.Repo)
		if err := os.Chmod(repo, 0o000); err != nil {
			t.Fatal(err)
		}

		//nolint:errcheck // a DIRECTORY mode, restored so TempDir can clean up
		t.Cleanup(func() { _ = os.Chmod(repo, 0o750) })

		if _, err := b.Prune(nil, nil); err == nil || !strings.Contains(err.Error(), c.Repo) {
			t.Fatalf("Prune = %v, want a refusal naming the directory it could not read", err)
		}
	})
}

// TestPublishRefusesAnUnopenablePrior: a prior shield the process cannot
// even OPEN is not an absent one. Absent means nobody has published this
// cell, and grey is information; here a document is there and nothing of
// it is known, not even that it is this board's. A run that saw nothing
// itself refuses, and the caller goes red.
func TestPublishRefusesAnUnopenablePrior(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	c := cell()
	b := board.Board{Dir: dir}

	if _, err := b.Publish(c, measured(t, c.Track)); err != nil {
		t.Fatalf("seeding the prior level: %v", err)
	}

	shield := paths(dir, c).shield
	if err := os.Chmod(shield, 0o000); err != nil {
		t.Fatal(err)
	}

	//nolint:errcheck // restored so TempDir can clean up
	t.Cleanup(func() { _ = os.Chmod(shield, 0o600) })

	got, err := b.Publish(c, blind(t, c.Track))
	if err == nil || !strings.Contains(err.Error(), c.String()) || got != "" {
		t.Fatalf("Publish = %q, %v, want a refusal naming the cell it could not read", got, err)
	}

	// A run that measured has a level to put there, whatever it was.
	if got, err := b.Publish(c, measured(t, c.Track)); err != nil || got != board.Published {
		t.Fatalf("Publish = %q, %v, want the measurement published", got, err)
	}
}

// TestOutcomeWords: what a run prints of each cell, which is how its
// reader tells them apart.
func TestOutcomeWords(t *testing.T) {
	t.Parallel()

	for got, want := range map[board.Outcome]string{
		board.Published: "published", board.Unmeasured: "unmeasured", board.Lowered: "lowered", board.Removed: "removed",
	} {
		if string(got) != want {
			t.Errorf("an outcome reads %q, want %q", got, want)
		}
	}
}

// TestPublishRefusesAnUnwritableCell: the repository's directory
// exists but nothing may be staged into it. A board that reported
// success here would leave last run's documents in place while
// claiming this run's judgment had been published.
func TestPublishRefusesAnUnwritableCell(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	c := cell()
	b := board.Board{Dir: dir}

	if _, err := b.Publish(c, measured(t, c.Track)); err != nil {
		t.Fatalf("seeding the cell: %v", err)
	}

	repo := filepath.Join(dir, c.Repo)

	if err := os.Chmod(repo, 0o500); err != nil {
		t.Fatal(err)
	}

	//nolint:errcheck // a DIRECTORY mode, restored so TempDir can clean up
	t.Cleanup(func() { _ = os.Chmod(repo, 0o750) })

	_, err := b.Publish(c, measured(t, c.Track))
	if err == nil || !strings.Contains(err.Error(), c.String()) {
		t.Fatalf("Publish = %v, want a refusal naming the cell it could not stage", err)
	}
}

// TestPruneRefusesWhatItCannotRemove: a cell Prune names but cannot
// delete must fail loudly. Returning the cell as removed while the
// document stayed would tell the caller a level was retracted that a
// reader can still fetch.
func TestPruneRefusesWhatItCannotRemove(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	c := cell()

	// A non-empty directory wearing a report's name: the layout reads
	// it as a cell, and removing it cannot succeed.
	at := paths(dir, c)
	if err := os.MkdirAll(at.report, 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(at.report, "occupant"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := board.Board{Dir: dir}.Prune(nil, nil)
	if err == nil || !strings.Contains(err.Error(), c.String()) {
		t.Fatalf("Prune = %v, want a refusal naming the cell it could not remove", err)
	}
}

// TestPruneRefusesABoardThatIsNotADirectory: --out-dir pointed at a
// file is an operator error, and the run must say so rather than read
// the board as holding nothing — which is what an empty listing would
// mean, and would prune every cell the board actually has.
func TestPruneRefusesABoardThatIsNotADirectory(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "board")
	if err := os.WriteFile(file, []byte("not a board"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := (board.Board{Dir: file}).Prune(nil, nil); err == nil {
		t.Fatal("Prune read a regular file as an empty board")
	}
}

// TestTidyRefusesADirectoryItCannotRemove: the emptied repository
// directory is the last thing a prune clears, and a board that left
// one behind names a repository it no longer says anything about. A
// failure to clear it is reported rather than swallowed, because the
// caller's next action is to publish that board.
func TestTidyRefusesADirectoryItCannotRemove(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	c := cell()
	b := board.Board{Dir: dir}

	if _, err := b.Publish(c, measured(t, c.Track)); err != nil {
		t.Fatalf("seeding the cell: %v", err)
	}

	// Readable and traversable, but not writable: the cell's documents
	// still delete (their own directory allows it), and the now-empty
	// repository directory cannot, because that removal writes here.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}

	//nolint:errcheck // a DIRECTORY mode, restored so TempDir can clean up
	t.Cleanup(func() { _ = os.Chmod(dir, 0o750) })

	if _, err := b.Prune(nil, nil); err == nil || !strings.Contains(err.Error(), c.Repo) {
		t.Fatalf("Prune = %v, want a refusal naming the directory it could not remove", err)
	}
}

// TestPrune: a cell the population no longer holds produces no file,
// and the removals are named so a reader can tell deletion from
// absence.
func TestPrune(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	b := board.Board{Dir: dir}

	held := []board.Cell{
		{Repo: "widget", Track: level.TrackSource},
		{Repo: "widget", Track: level.TrackBuild},
		{Repo: "signer", Track: level.TrackSource},
		{Repo: "signer", Track: level.TrackBuild},
		{Repo: "gone", Track: level.TrackDependency},
	}

	for _, c := range held {
		if _, err := b.Publish(c, measured(t, c.Track)); err != nil {
			t.Fatalf("Publish %s: %v", c, err)
		}
	}

	// A file the board did not write, in a repository directory that
	// survives: not the board's to delete.
	stray := filepath.Join(dir, "widget", "notes.md")
	if err := os.WriteFile(stray, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}

	keep := []board.Cell{
		{Repo: "widget", Track: level.TrackSource},
		{Repo: "widget", Track: level.TrackBuild},
		{Repo: "signer", Track: level.TrackSource},
	}

	removed, err := b.Prune(keep, nil)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}

	want := map[string]bool{"signer build": true, "gone dependency": true}
	if len(removed) != len(want) {
		t.Fatalf("removed = %v, want %v", removed, want)
	}

	for _, c := range removed {
		if !want[c.String()] {
			t.Fatalf("Prune removed %s, which the population still holds", c)
		}
	}

	for _, c := range keep {
		at := paths(dir, c)
		for _, p := range []string{at.report, at.shield} {
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("Prune removed a cell the population holds: %s", p)
			}
		}
	}

	for _, c := range []board.Cell{
		{Repo: "signer", Track: level.TrackBuild},
		{Repo: "gone", Track: level.TrackDependency},
	} {
		at := paths(dir, c)
		for _, p := range []string{at.report, at.shield} {
			if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s survived the prune: %v", p, err)
			}
		}
	}

	if _, err := os.Stat(stray); err != nil {
		t.Fatalf("Prune deleted a file the board did not write: %v", err)
	}

	// The emptied repository directory goes; the one still holding a
	// cell stays.
	if _, err := os.Stat(filepath.Join(dir, "gone")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an emptied repository directory survived: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dir, "widget")); err != nil {
		t.Fatalf("a repository directory still holding cells was removed: %v", err)
	}
}

// TestPruneEdges: the states a prune meets that are not a full board.
func TestPruneEdges(t *testing.T) {
	t.Parallel()

	t.Run("a board that does not exist yet prunes nothing", func(t *testing.T) {
		t.Parallel()

		b := board.Board{Dir: filepath.Join(t.TempDir(), "absent")}

		removed, err := b.Prune(nil, nil)
		if err != nil || len(removed) != 0 {
			t.Fatalf("Prune = %v, %v", removed, err)
		}
	})

	t.Run("a track this release does not judge is not this release's to delete", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "widget"), 0o750); err != nil {
			t.Fatal(err)
		}

		// A board written by a stele that judges a track this one does
		// not: pruning it would silently narrow somebody's board to
		// our own vocabulary.
		future := filepath.Join(dir, "widget", "platform.report.json")
		if err := os.WriteFile(future, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}

		b := board.Board{Dir: dir}

		removed, err := b.Prune(nil, nil)
		if err != nil || len(removed) != 0 {
			t.Fatalf("Prune = %v, %v", removed, err)
		}

		if _, err := os.Stat(future); err != nil {
			t.Fatalf("a track this release does not judge was deleted: %v", err)
		}
	})

	t.Run("loose files at the board root are not cells", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()

		readme := filepath.Join(dir, "README.md")
		if err := os.WriteFile(readme, []byte("the board"), 0o600); err != nil {
			t.Fatal(err)
		}

		b := board.Board{Dir: dir}
		if _, err := b.Prune(nil, nil); err != nil {
			t.Fatalf("Prune: %v", err)
		}

		if _, err := os.Stat(readme); err != nil {
			t.Fatalf("Prune deleted a file at the board root: %v", err)
		}
	})
}

// populate publishes one measured cell per name, so a prune has
// something to be wrong about.
func populate(t *testing.T, b board.Board, cells ...board.Cell) {
	t.Helper()

	for _, c := range cells {
		if _, err := b.Publish(c, measured(t, c.Track)); err != nil {
			t.Fatalf("Publish %s: %v", c, err)
		}
	}
}

func exists(t *testing.T, dir string, c board.Cell) bool {
	t.Helper()

	at := paths(dir, c)

	_, rerr := os.Stat(at.report)
	_, serr := os.Stat(at.shield)

	if rerr == nil && serr == nil {
		return true
	}

	if errors.Is(rerr, os.ErrNotExist) && errors.Is(serr, os.ErrNotExist) {
		return false
	}

	t.Fatalf("%s is half a cell: %v / %v", c, rerr, serr)

	return false
}

// TestPruneSpares: the difference between a repository the population
// no longer holds and one this run could not look at. Both are absent
// from the cells a run measured, and merging them lets a narrowed
// enumeration delete a level somebody proved with no run red over it,
// because a deleted cell is one no reader can find.
func TestPruneSpares(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	b := board.Board{Dir: dir}

	var (
		mine    = board.Cell{Repo: "canon", Track: level.TrackSource}
		unseen  = board.Cell{Repo: "vault", Track: level.TrackSource}
		deleted = board.Cell{Repo: "gone", Track: level.TrackBuild}
	)

	populate(t, b, mine, unseen, deleted)

	removed, err := b.Prune([]board.Cell{mine}, []string{"vault"})
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}

	if len(removed) != 1 || removed[0] != deleted {
		t.Fatalf("removed = %v, want the repository the population no longer holds", removed)
	}

	if !exists(t, dir, unseen) {
		t.Error("a repository this run could not look at lost the level somebody proved for it")
	}

	if exists(t, dir, deleted) {
		t.Error("a repository the population no longer holds kept a cell nobody measured")
	}

	if !exists(t, dir, mine) {
		t.Error("a measured cell was pruned")
	}

	// The spared repository keeps its directory too: tidy is bounded
	// by the same predicate the prune ran under.
	if _, err := os.Stat(filepath.Join(dir, "vault")); err != nil {
		t.Errorf("the spared repository's directory went: %v", err)
	}
}

// TestPruneRepo: a run that judged ONE repository answered for that
// repository and said nothing whatever about anybody else's cells.
// "Said nothing" must not publish as "removed", which is exactly what
// a whole-board prune would make it — the board another run maintains
// would be a board this run just emptied.
func TestPruneRepo(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	b := board.Board{Dir: dir}

	var (
		mine      = board.Cell{Repo: "canon", Track: level.TrackSource}
		stale     = board.Cell{Repo: "canon", Track: level.TrackBuild}
		neighbour = board.Cell{Repo: "lab", Track: level.TrackSource}
	)

	populate(t, b, mine, stale, neighbour)

	removed, err := b.PruneRepo("canon", []board.Cell{mine})
	if err != nil {
		t.Fatalf("PruneRepo: %v", err)
	}

	if len(removed) != 1 || removed[0] != stale {
		t.Fatalf("removed = %v, want the one cell this repository no longer holds", removed)
	}

	if exists(t, dir, stale) {
		t.Error("a cell this repository stopped declaring survived its own run")
	}

	if !exists(t, dir, neighbour) {
		t.Error("a run over one repository deleted another repository's cell")
	}

	if !exists(t, dir, mine) {
		t.Error("a measured cell was pruned")
	}
}

// TestPruneRepoEmptiesOnlyItself: a repository that declares no track
// at all removes its own cells and leaves the board otherwise exactly
// as it found it — including a neighbour's empty directory, which is
// not this run's to tidy.
func TestPruneRepoEmptiesOnlyItself(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	b := board.Board{Dir: dir}

	mine := board.Cell{Repo: "canon", Track: level.TrackSource}
	populate(t, b, mine, board.Cell{Repo: "lab", Track: level.TrackSource})

	// A neighbour another run emptied but has not tidied.
	hollow := filepath.Join(dir, "hollow")
	if err := os.MkdirAll(hollow, 0o750); err != nil {
		t.Fatal(err)
	}

	removed, err := b.PruneRepo("canon", nil)
	if err != nil {
		t.Fatalf("PruneRepo: %v", err)
	}

	if len(removed) != 1 || removed[0] != mine {
		t.Fatalf("removed = %v, want this repository's one cell", removed)
	}

	if _, err := os.Stat(filepath.Join(dir, "canon")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the emptied repository's own directory survived: %v", err)
	}

	if _, err := os.Stat(hollow); err != nil {
		t.Errorf("a run over one repository tidied a directory it did not answer for: %v", err)
	}
}
