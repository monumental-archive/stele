package verify_test

import (
	"maps"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/verify"
)

// twoBranchPolicy is the default policy protecting a second branch,
// declared after main.
func twoBranchPolicy(t *testing.T) *policy.Policy {
	t.Helper()

	p := loadPolicy(t)
	second := p.Source.ProtectedBranches[0]
	name := "stable"
	second.Name = &name
	p.Source.ProtectedBranches = append(p.Source.ProtectedBranches, second)

	return p
}

// branches serves one history per branch, all over the same line and
// notes, and counts what is taken from each: a walk takes its branch's
// history exactly once.
type branches struct {
	fakeHistory

	tips  map[string]string
	taken map[string]int
}

//nolint:ireturn // the seam under test: verify.HistorySource declares it
func (b branches) HistoryAt(ref string) (verify.History, error) {
	b.taken[ref]++

	tip, ok := b.tips[ref]
	if !ok {
		return nil, fakeError("no such ref " + ref)
	}

	h := b.fakeHistory
	h.start = tip

	return h, nil
}

// TestProtectedChainsLink: the first declared branch whose walk holds
// the link answers, each branch is walked at most once and only when
// needed, and a verdict or a refusal stands for every later lookup.
func TestProtectedChainsLink(t *testing.T) {
	t.Parallel()

	const (
		mainRef   = "refs/heads/main"
		stableRef = "refs/heads/stable"
		none      = " carries no verified chain link on a declared protected branch"

		bothRefused = " (walks refused: refs/heads/main: no such ref refs/heads/main\n" +
			"refs/heads/stable: no such ref refs/heads/stable)"
	)

	// The default chain is c2 → c1; c3 is a commit past it, linked by
	// nothing.
	tests := []struct {
		name    string
		tips    map[string]string
		lookups []string
		// want is each lookup's refusal, "" for a link found.
		want  []string
		walks map[string]int
	}{
		{
			name:    "the first branch holds every link, the second is never walked",
			tips:    map[string]string{mainRef: revC2, stableRef: revC1},
			lookups: []string{revC2, revC1, revC2},
			want:    []string{"", "", ""},
			walks:   map[string]int{mainRef: 1},
		},
		{
			name:    "a refused walk is not named when another branch holds the link",
			tips:    map[string]string{stableRef: revC2},
			lookups: []string{revC2, revC1},
			want:    []string{"", ""},
			walks:   map[string]int{mainRef: 1, stableRef: 1},
		},
		{
			name:    "both walks pass and neither holds the link",
			tips:    map[string]string{mainRef: revC2, stableRef: revC2},
			lookups: []string{revC3, revC3},
			want:    []string{"commit " + revC3 + none, "commit " + revC3 + none},
			walks:   map[string]int{mainRef: 1, stableRef: 1},
		},
		{
			name:    "every walk refuses, and each refusal is joined to every answer",
			lookups: []string{revC2, revC1},
			want: []string{
				"commit " + revC2 + none + bothRefused,
				"commit " + revC1 + none + bothRefused,
			},
			walks: map[string]int{mainRef: 1, stableRef: 1},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			src := branches{fakeHistory: defaultChain(t), tips: tt.tips, taken: map[string]int{}}

			chains := verify.NewProtectedChains(twoBranchPolicy(t),
				verify.Repository{Owner: "acme", Name: "widget"}, src, fakeBV{}, discardLog)

			for i, commit := range tt.lookups {
				link, err := chains.Link(commit)

				switch {
				case tt.want[i] != "":
					if err == nil || err.Error() != tt.want[i] {
						t.Fatalf("lookup %d = %v, want %q", i, err, tt.want[i])
					}
				case err != nil:
					t.Fatalf("lookup %d = %v", i, err)
				case link.Revision() != commit:
					t.Fatalf("lookup %d returned the link at %s, want %s", i, link.Revision(), commit)
				}
			}

			if !maps.Equal(src.taken, tt.walks) {
				t.Errorf("histories taken = %v, want %v", src.taken, tt.walks)
			}
		})
	}
}

// TestProtectedChainsWithoutASourceSection: a policy that protects no
// branch has no chain to look a link up in, and says so.
func TestProtectedChainsWithoutASourceSection(t *testing.T) {
	t.Parallel()

	p := loadPolicy(t)
	p.Source = nil

	_, err := verify.NewProtectedChains(p, verify.Repository{Owner: "acme", Name: "widget"},
		branches{}, fakeBV{}, discardLog).Link(revC1)
	if err == nil || !strings.Contains(err.Error(), "the verify policy declares no source section") {
		t.Fatalf("Link = %v, want the section refusal", err)
	}
}
