package tbtest_test

import (
	"bytes"
	"path"
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/tbtest"
)

// refuses is a helper that fails the test it is handed, and never comes
// back.
func refuses(tb testing.TB) {
	tb.Helper()
	tb.Errorf("first: %d", 1)
	tb.Fatalf("then: %s", tb.TempDir())
	tb.Errorf("never said")
}

// carriesOn is one that comes back.
func carriesOn(tb testing.TB) {
	tb.Helper()
	tb.Errorf("one")
	tb.Errorf("two")
}

// checker fails the test it holds, and does not say that it helps.
type checker struct{ testing.TB }

func (c checker) fail() { c.Fatalf("here") }

// quiet is a testing.TB whose Fatalf comes back.
type quiet struct{ testing.TB }

func (q quiet) Fatalf(format string, args ...any) { q.Errorf(format, args...) }

// helped counts how often it is told that a function helps.
type helped struct {
	testing.TB

	times int
}

func (h *helped) Helper() { h.times++ }

// TestRefusedIsAHelper: it tells the test it is handed so, once.
func TestRefusedIsAHelper(t *testing.T) {
	t.Parallel()

	tb := &helped{TB: t}
	tbtest.Refused(tb, "the dir", carriesOn)

	if tb.times != 1 {
		t.Errorf("Refused called Helper %d time(s) on the test's own TB, want once", tb.times)
	}
}

// TestNoDirectoryToGive: a stand-in with none refuses the helper that
// asks for one, where it asks.
func TestNoDirectoryToGive(t *testing.T) {
	t.Parallel()

	got := tbtest.Refused(t, "", refuses)
	if want := []string{"first: 1", "no temporary directory"}; !slices.Equal(got.Said, want) || got.Blamed != "" {
		t.Errorf("Refused = %+v, want %q at the call", got, want)
	}
}

// TestRefusals: what a helper said and where it is reported, and nothing
// of one that did not refuse.
func TestRefusals(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name   string
		ask    func(tb testing.TB)
		said   []string
		blamed string
	}{
		{name: "a helper that is content", ask: func(tb testing.TB) { tb.Helper() }},
		{name: "one that never comes back", ask: refuses, said: []string{"first: 1", "then: the dir"}},
		{name: "one that does", ask: carriesOn, said: []string{"one", "two"}},
		{
			name: "one through a function that does not say it helps",
			ask:  func(tb testing.TB) { tb.Helper(); checker{tb}.fail() },
			said: []string{"here"}, blamed: "tbtest_test.checker.fail",
		},
		{
			name: "one that says so after one that did not",
			ask:  func(tb testing.TB) { tb.Helper(); checker{quiet{tb}}.fail(); carriesOn(tb) },
			said: []string{"here", "one", "two"},
		},
		{
			// A function whose name sorts before the test's own.
			name: "one through the standard library",
			ask: func(tb testing.TB) {
				tb.Helper()
				bytes.Map(func(r rune) rune { tb.Helper(); tb.Errorf("here"); return r }, []byte("x"))
			},
			said: []string{"here"}, blamed: "bytes.Map",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := tbtest.Refused(t, "the dir", tt.ask)
			if !slices.Equal(got.Said, tt.said) || path.Base(got.Blamed) != path.Base(tt.blamed) {
				t.Fatalf("Refused = %+v, want %q in %q", got, tt.said, tt.blamed)
			}
		})
	}
}
