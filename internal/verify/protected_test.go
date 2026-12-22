package verify_test

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/verify"
)

// twoBranchPolicy is the default policy protecting a second branch,
// declared after main, with its ledger in its own notes ref.
func twoBranchPolicy(t *testing.T) *policy.Policy {
	t.Helper()

	p := loadPolicy(t)
	second := p.Source.ProtectedBranches[0]
	name, notesRef := "stable", "refs/notes/chain/stable"
	second.Name, second.NotesRef = &name, &notesRef
	p.Source.ProtectedBranches = append(p.Source.ProtectedBranches, second)

	return p
}

// branches serves the default chain, as each branch it has would hold
// it, and counts what is taken from each: a walk takes its branch's
// history exactly once.
type branches struct {
	t     *testing.T
	refs  []string
	taken map[string]int
}

func (b branches) HistoryAt(_ context.Context, of *policy.ProtectedBranch, start string) (*chain.History, error) {
	b.taken[start]++

	if !slices.Contains(b.refs, start) || start != of.Ref() {
		return nil, fakeError("no such ref " + start)
	}

	return line(b.t, chainWorld{t: b.t, ref: start}.ledger(revC1, revC2), revC2, revC1), nil
}

// TestProtectedChainsLink: the first declared branch whose walk holds
// the link answers, each branch is walked at most once and only when
// needed, and a verdict or a refusal stands for every later lookup.
func TestProtectedChainsLink(t *testing.T) {
	t.Parallel()

	const (
		none = " carries no verified chain link on a declared protected branch"

		bothRefused = " (walks refused: refs/heads/main: no such ref refs/heads/main\n" +
			"refs/heads/stable: no such ref refs/heads/stable)"
	)

	// The default chain is c2 → c1; c3 is a commit past it, linked by
	// nothing.
	tests := []struct {
		name    string
		refs    []string
		lookups []string
		// want is each lookup's refusal, "" for a link found.
		want  []string
		walks map[string]int
	}{
		{
			name:    "the first branch holds every link, the second is never walked",
			refs:    []string{mainRef, stableRef},
			lookups: []string{revC2, revC1, revC2},
			want:    []string{"", "", ""},
			walks:   map[string]int{mainRef: 1},
		},
		{
			name:    "a refused walk is not named when another branch holds the link",
			refs:    []string{stableRef},
			lookups: []string{revC2, revC1},
			want:    []string{"", ""},
			walks:   map[string]int{mainRef: 1, stableRef: 1},
		},
		{
			name:    "both walks pass and neither holds the link",
			refs:    []string{mainRef, stableRef},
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

			src := branches{t: t, refs: tt.refs, taken: map[string]int{}}

			chains := verify.NewProtectedChains(twoBranchPolicy(t),
				verify.Repository{Owner: "acme", Name: "widget"}, src, fakeBV{}, discardLog)

			for i, commit := range tt.lookups {
				link, err := chains.Link(t.Context(), commit)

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
		branches{}, fakeBV{}, discardLog).Link(t.Context(), revC1)
	if err == nil || !strings.Contains(err.Error(), "the policy declares no source section") {
		t.Fatalf("Link = %v, want the section refusal", err)
	}
}
