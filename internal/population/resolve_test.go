package population_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/level"
	"github.com/monumental-archive/stele/internal/population"
)

// listingForge is a forge that can list, asked nothing else.
type listingForge struct {
	gh.Forge
	lister
}

// TestResolve: a forge that lists is asked for its listing, and one that
// cannot still serves the scope that needs none.
func TestResolve(t *testing.T) {
	t.Parallel()

	org, repo := population.Scope{Org: "acme"}, population.Scope{Repo: "acme/widget"}

	for _, tt := range []struct {
		name   string
		scope  population.Scope
		forge  gh.Forge
		want   []string
		refuse string
	}{
		{
			name: "an organisation, over a forge that lists", scope: org,
			forge: listingForge{lister: lister{repos: []gh.Repo{{Name: "lab"}}}}, want: []string{"lab"},
		},
		{name: "a repository, over one that cannot", scope: repo, forge: struct{ gh.Forge }{}, want: []string{"widget"}},
		{
			name: "an organisation, over one that cannot", scope: org, forge: struct{ gh.Forge }{},
			refuse: "this forge cannot list acme",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			set, err := population.Resolve(context.Background(), tt.scope, tt.forge, nil)
			if tt.refuse != "" {
				if set != nil || err == nil || !strings.Contains(err.Error(), tt.refuse) {
					t.Fatalf("Resolve = %v, %v, want %q", set, err, tt.refuse)
				}

				return
			}

			if err != nil {
				t.Fatalf("Resolve = %v", err)
			}

			if got, merr := set.Members(level.TrackBuild); merr != nil || !slices.Equal(got, tt.want) {
				t.Errorf("Members = %q, %v, want %q", got, merr, tt.want)
			}
		})
	}
}
