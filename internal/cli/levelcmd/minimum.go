package levelcmd

import (
	"flag"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/monumental-archive/stele/internal/level"
)

// minimums is --at-least: the level each track of a run is held to. It
// takes the tracks the run judges, so a minimum nothing could be held to
// is refused as the flag is read. A track given two is held to both,
// which is the higher.
type minimums struct {
	tracks []level.Track
	levels map[level.Track]int
}

// newMinimums asks nothing yet of a run that judges tracks.
func newMinimums(tracks ...level.Track) *minimums {
	return &minimums{tracks: tracks, levels: map[level.Track]int{}}
}

// String implements flag.Value. Nothing is asked by default.
func (*minimums) String() string { return "" }

// Set implements flag.Value.
func (m *minimums) Set(value string) error {
	held, number := m.tracks, value

	if name, of, one := strings.Cut(value, "="); one {
		at := slices.IndexFunc(m.tracks, func(t level.Track) bool { return t.Key() == name })
		if at < 0 {
			return fmt.Errorf("this run does not judge %q, only %s", name, m.judged())
		}

		held, number = m.tracks[at:at+1], of
	}

	for _, t := range held {
		n, err := strconv.Atoi(number)
		if err != nil || n < 1 || n > t.Top() {
			return fmt.Errorf("the %s track has levels 1 to %d", t.Key(), t.Top())
		}

		m.levels[t] = max(n, m.levels[t])
	}

	return nil
}

// register declares --at-least.
func (m *minimums) register(fs *flag.FlagSet) {
	fs.Var(m, "at-least", "fail unless the measurement reaches this `level`: 3 for every track judged,"+
		" or build=3 for one; repeatable, and never changes the level reported")
}

// asked reports whether the run was given any minimum.
func (m *minimums) asked() bool { return len(m.levels) > 0 }

// hold is a judgment held to the minimum its track was given, and the
// judgment itself where it was given none.
func (m *minimums) hold(a *level.Assessment) *level.Assessment {
	if n, asked := m.levels[a.Track()]; asked {
		return a.AtLeast(n)
	}

	return a
}

// judged lists the tracks of the run.
func (m *minimums) judged() string {
	names := make([]string, 0, len(m.tracks))
	for _, t := range m.tracks {
		names = append(names, t.Key())
	}

	return strings.Join(names, ", ")
}
