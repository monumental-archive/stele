package tbtest_test

import (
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
