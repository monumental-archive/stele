package level_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/level"
)

// The Markdown a requirement's text leaves behind: a link is its words,
// and emphasis, code ticks and list markers are nothing. A marker has its
// item on the same line, so a sentence whose last word is a number on a
// line of its own keeps it. An underscore is emphasis only at a word's
// edge, so an identifier keeps its own.
var (
	markdownItem       = regexp.MustCompile(`(?m)^[ \t]*(?:[-*+]|\d+\.)[ \t]+`)
	markdownLink       = regexp.MustCompile(`\[([^\]]*)\](?:\([^)]*\)|\[[^\]]*\])?`)
	markdownUnderscore = regexp.MustCompile(`\b_([^_]+)_\b`)
	markdownMark       = strings.NewReplacer("*", "", "`", "")
)

// prose is a passage as its reader sees it: the words, without the
// Markdown that sets them and with every run of white space as one
// space.
func prose(markdown string) string {
	words := markdownItem.ReplaceAllString(markdown, "")
	words = markdownLink.ReplaceAllString(words, "$1")
	words = markdownUnderscore.ReplaceAllString(words, "$1")

	return strings.Join(strings.Fields(markdownMark.Replace(words)), " ")
}

// carried holds one requirement's text to the page it was copied from:
// a run of the page's own words, whole at both ends.
func carried(page string, r level.Requirement) error {
	if strings.Contains(" "+prose(page)+" ", " "+prose(r.Text)+" ") {
		return nil
	}

	return fmt.Errorf("%s: not in the recorded page: %q", r.ID, r.Text)
}

func TestCatalogueCarriesTheSpecificationsWords(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		track level.Track
		page  string
	}{
		{level.TrackBuild, "build-requirements.md.fixture"},
		{level.TrackSource, "source-requirements.md.fixture"},
		{level.TrackDependency, "dependency-track.md.fixture"},
	} {
		page, err := os.ReadFile(filepath.Join("testdata", "slsa-v1.2", tt.page))
		if err != nil {
			t.Fatal(err)
		}

		for _, r := range level.Requirements(tt.track) {
			t.Run(r.ID, func(t *testing.T) {
				t.Parallel()

				if err := carried(string(page), r); err != nil {
					t.Error(err)
				}
			})
		}
	}
}

func TestCatalogueTextAlteredByOneWord(t *testing.T) {
	t.Parallel()

	const page = "The producer MUST distribute provenance to\nartifact consumers. The producer MAY delegate."

	r := level.Requirement{ID: "planted", Text: "The producer MUST distribute provenance to artifact consumers."}
	if err := carried(page, r); err != nil {
		t.Errorf("the page's own sentence was refused: %v", err)
	}

	for _, altered := range []string{
		"The producer SHOULD distribute provenance to artifact consumers.",
		// Every letter is on the page, and the first word is not.
		"he producer MUST distribute provenance to artifact consumers.",
	} {
		r.Text = altered
		want := fmt.Sprintf("planted: not in the recorded page: %q", altered)

		if err := carried(page, r); err == nil || err.Error() != want {
			t.Errorf("carried = %v, want %s", err, want)
		}
	}
}

func TestProse(t *testing.T) {
	t.Parallel()

	for markdown, want := range map[string]string{
		"MUST\n\n-   Record it.\n1.  Keep it.": "MUST Record it. Keep it.",
		"has Source Level\n0.\n\nAt":           "has Source Level 0. At",
		"two\n  lines":                         "two lines",
		"*Accuracy:* it **MUST** _hold_.":      "Accuracy: it MUST hold.",
		"prohibit `git push --force`":          "prohibit git push --force",
		"a [Source VSA](#vsa), signed":         "a Source VSA, signed",
		"the [levels][build levels] here":      "the levels here",
		"[External parameters] MUST be":        "External parameters MUST be",
		"other than ORG_SOURCE_.":              "other than ORG_SOURCE_.",
	} {
		if got := prose(markdown); got != want {
			t.Errorf("prose(%q) = %q, want %q", markdown, got, want)
		}
	}
}
