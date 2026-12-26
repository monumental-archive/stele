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
// line of its own keeps it. A heading, and a label that opens a
// paragraph, is a sentence of its own. An underscore is emphasis only at
// a word's edge, so an identifier keeps its own. An abbreviation loses
// its full stops, which end no sentence.
var (
	markdownHeading    = regexp.MustCompile(`(?m)^#+[ \t]+(.*)$`)
	markdownLabel      = regexp.MustCompile(`(?m)^\*([^*]+):\*`)
	markdownItem       = regexp.MustCompile(`(?m)^[ \t]*(?:[-*+]|\d+\.)[ \t]+`)
	markdownLink       = regexp.MustCompile(`\[([^\]]*)\](?:\([^)]*\)|\[[^\]]*\])?`)
	markdownUnderscore = regexp.MustCompile(`\b_([^_]+)_\b`)
	markdownMark       = strings.NewReplacer("*", "", "`", "", "e.g.", "eg", "i.e.", "ie")
)

// prose is a passage as its reader sees it: the words, without the
// Markdown that sets them and with every run of white space as one
// space.
func prose(markdown string) string {
	words := markdownHeading.ReplaceAllString(markdown, "$1.")
	words = markdownLabel.ReplaceAllString(words, "$1.")
	words = markdownItem.ReplaceAllString(words, "")
	words = markdownLink.ReplaceAllString(words, "$1")
	words = markdownUnderscore.ReplaceAllString(words, "$1")

	return strings.Join(strings.Fields(markdownMark.Replace(words)), " ")
}

// carried holds one requirement's text to the page it was copied from: a
// run of the page's own words, and whole. It starts where the page starts
// a sentence or a cell, and it ends with a full stop or with its cell.
func carried(page string, r level.Requirement) error {
	text := prose(r.Text)

	end := `(?: |$)`
	if !strings.HasSuffix(text, ".") {
		end = ` \|`
	}

	whole := regexp.MustCompile(`(?:^|[.>|] )` + regexp.QuoteMeta(text) + end)
	if whole.MatchString(prose(page)) {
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

	const page = "## Provenance\n\nThe producer MUST distribute provenance to\nartifact consumers." +
		" It MAY delegate (e.g. to a registry, etc.).\n\n" +
		"It MUST:\n\n-   Record it.\n\n| Inventory | A producer MUST list what it ships | ✓ |\n"

	for _, tt := range []struct {
		name, text string
		carried    bool
	}{
		{"a sentence", "The producer MUST distribute provenance to artifact consumers.", true},
		{"two sentences", "The producer MUST distribute provenance to artifact consumers." +
			" It MAY delegate (e.g. to a registry, etc.).", true},
		{"a cell with no full stop", "A producer MUST list what it ships", true},
		{"one word altered", "The producer SHOULD distribute provenance to artifact consumers.", false},
		{"a sentence without its start", "MUST distribute provenance to artifact consumers.", false},
		{"a sentence without its end", "The producer MUST distribute provenance", false},
		{"a sentence cut before an abbreviation", "to a registry, etc.).", false},
		{"a sentence cut after an abbreviation", "It MAY delegate (e.g.", false},
		{"a sentence that runs into a list", "It MUST: Record it.", true},
		{"a list item without its sentence", "Record it.", false},
		{"a cell without its start", "MUST list what it ships", false},
		{"a cell without its end", "A producer MUST list", false},
		{"nothing", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			want := ""
			if !tt.carried {
				want = fmt.Sprintf("planted: not in the recorded page: %q", tt.text)
			}

			got := ""
			if err := carried(page, level.Requirement{ID: "planted", Text: tt.text}); err != nil {
				got = err.Error()
			}

			if got != want {
				t.Errorf("carried = %q, want %q", got, want)
			}
		})
	}
}

func TestProse(t *testing.T) {
	t.Parallel()

	for markdown, want := range map[string]string{
		"MUST\n\n-   Record it.\n1.  Keep it.": "MUST Record it. Keep it.",
		"has Source Level\n0.\n\nAt":           "has Source Level 0. At",
		"#### Process\n\nIt MUST hold.":        "Process. It MUST hold.",
		"-   *Integrity:* It MUST hold.":       "Integrity: It MUST hold.",
		"a form (e.g. a diff), i.e. text":      "a form (eg a diff), ie text",
		"two\n  lines":                         "two lines",
		"*Accuracy:* it **MUST** _hold_.":      "Accuracy. it MUST hold.",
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
