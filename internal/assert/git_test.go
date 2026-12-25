package assert_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/report"
)

// fetchedTags is a git reader that fetched what it reads, and counts
// the remotes that ignored the commits-only filter.
type fetchedTags struct {
	*fakeTags

	ignored int
}

func (f fetchedTags) FilterIgnored() int { return f.ignored }

// TestAuditsReportIgnoredFilters: both audits that read through a
// fetch state how many remotes ignored the filter.
func TestAuditsReportIgnoredFilters(t *testing.T) {
	t.Parallel()

	quiet := func(string, ...any) {}

	t.Run("chains", func(t *testing.T) {
		t.Parallel()

		git := fetchedTags{&fakeTags{notes: map[string][]chain.Noted{"widget": foundedLedger()}}, 2}

		rep, err := assert.Chains(t.Context(), loadChainsPolicy(t), orgPop(t, oneRepo(), nil), git,
			&fakeChainVerifier{links: map[string]int{"widget": 1}}, mainOnly, report.NewJournal(), quiet)
		if err != nil {
			t.Fatalf("Chains = %v", err)
		}

		assertFact(t, rep, "gitFilterIgnored", "2")
	})

	t.Run("tags", func(t *testing.T) {
		t.Parallel()

		rep, err := assert.Tags(t.Context(), loadTagsPolicy(t), repoPop(t, "acme/widget"),
			fetchedTags{conformantTags(), 2}, &fakeTagVerifier{}, mainOnly, report.NewJournal(), quiet)
		if err != nil {
			t.Fatalf("Tags = %v", err)
		}

		assertFact(t, rep, "gitFilterIgnored", "2")
	})
}
