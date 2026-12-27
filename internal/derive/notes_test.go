package derive_test

import (
	"strings"
	"testing"

	"github.com/Masterminds/semver/v3"

	"github.com/monumental-archive/stele/internal/derive"
)

// The conventions measured in the corpus: the canon's cliff.toml groups,
// GitHub's URL shapes.
func testNotes(t *testing.T) *derive.Notes {
	t.Helper()

	n, err := derive.NewNotes(&derive.NotesOptions{
		Groups: map[string]string{
			"feat": "Added",
			"fix":  "Fixed",
			"docs": "Documentation",
			"perf": "Changed",
		},
		Order:         []string{"Breaking", "Added", "Changed", "Fixed", "Documentation"},
		BreakingGroup: "Breaking",
		CompareURL:    "https://example.test/o/r/compare/",
		ReleaseURL:    "https://example.test/o/r/releases/tag/",
		PullURL:       "https://example.test/o/r/pull/",
	})
	if err != nil {
		t.Fatalf("NewNotes: %v", err)
	}

	return &n
}

func TestNewNotesRefuses(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts derive.NotesOptions
		want string
	}{
		{
			name: "empty heading in the ordering",
			opts: derive.NotesOptions{Order: []string{""}},
			want: "derive: an empty heading cannot be ordered",
		},
		{
			name: "heading ordered twice",
			opts: derive.NotesOptions{Order: []string{"Added", "Added"}},
			want: `derive: heading "Added" is ordered twice`,
		},
		// Refused rather than appended last: silently ordering it is a
		// decision nobody made, and it would move on the next addition.
		{
			name: "a heading appears in no ordering",
			opts: derive.NotesOptions{Groups: map[string]string{"feat": "Added"}, Order: []string{"Fixed"}},
			want: `derive: heading "Added" for type "feat" appears in no ordering`,
		},
		{
			name: "the breaking heading appears in no ordering",
			opts: derive.NotesOptions{Order: []string{"Added"}, BreakingGroup: "Breaking"},
			want: `derive: breaking heading "Breaking" appears in no ordering`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := derive.NewNotes(&tc.opts)
			if err == nil {
				t.Fatal("NewNotes accepted conventions it cannot render deterministically")
			}

			if err.Error() != tc.want {
				t.Errorf("NewNotes error = %q, want %q", err, tc.want)
			}
		})
	}
}

// An empty heading in Groups is DECLARED silence, not a configuration
// defect: it silences exactly its key while the bare-type fallback still
// applies to every other scope, and a break in the silenced scope still
// surfaces.
func TestDeclaredSilence(t *testing.T) {
	notes, err := derive.NewNotes(&derive.NotesOptions{
		Groups: map[string]string{
			"chore":        "Miscellaneous",
			"chore(canon)": "", // declared silence for exactly this scope
			"fix":          "Fixed",
		},
		Order:         []string{"Breaking", "Fixed", "Miscellaneous"},
		BreakingGroup: "Breaking",
	})
	if err != nil {
		t.Fatalf("NewNotes refused declared silence: %v", err)
	}

	got, err := notes.Render(&derive.Release{
		Version: mustVersion(t, "1.1.0"),
		Date:    "2026-08-18",
	}, parseAll(t,
		"chore(canon): bump the canon pin",
		"chore(deps): bump a dependency",
		"chore: tidy the taskfile",
		"chore(canon)!: retire the v2 note format",
		"fix: close the right file",
	))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	want := "## 1.1.0 - 2026-08-18\n" +
		"\n### Breaking\n\n- **canon:** retire the v2 note format\n" +
		"\n### Fixed\n\n- close the right file\n" +
		"\n### Miscellaneous\n\n- tidy the taskfile\n- **deps:** bump a dependency\n"
	if got != want {
		t.Errorf("Render() =\n%s\nwant\n%s", got, want)
	}
}

func TestRenderRefuses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		notes *derive.Notes
		rel   derive.Release
		want  string
	}{
		{
			name:  "conventions not built by NewNotes",
			notes: &derive.Notes{},
			rel:   derive.Release{Version: mustVersion(t, "1.0.0")},
			want:  "derive: notes conventions were not built by NewNotes",
		},
		{
			name:  "no version",
			notes: testNotes(t),
			want:  "derive: no version to render notes for",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.notes.Render(&tc.rel, nil)
			if err == nil {
				t.Fatalf("Render() = %q, want an error", got)
			}

			if got != "" || err.Error() != tc.want {
				t.Errorf("Render() = %q, %q; want no text and %q", got, err, tc.want)
			}
		})
	}
}

// The shape the corpus renders, reproduced from commits alone.
func TestRenderSection(t *testing.T) {
	got, err := testNotes(t).Render(&derive.Release{
		Version:   mustVersion(t, "1.29.1"),
		Previous:  mustVersion(t, "1.29.0"),
		TagPrefix: "v",
		Date:      "2026-08-15",
	}, parseAll(t,
		"feat: lint gate stubs for trigger closure (#432)",
		"fix: read the trusted root without a pipeline (#438)",
		"docs: document the ledger-fork heal path (#435)",
		"chore: tidy up (#400)",
	))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	want := "## [1.29.1](https://example.test/o/r/compare/v1.29.0...v1.29.1) - 2026-08-15\n" +
		"\n### Added\n\n" +
		"- lint gate stubs for trigger closure ([#432](https://example.test/o/r/pull/432))\n" +
		"\n### Fixed\n\n" +
		"- read the trusted root without a pipeline ([#438](https://example.test/o/r/pull/438))\n" +
		"\n### Documentation\n\n" +
		"- document the ledger-fork heal path ([#435](https://example.test/o/r/pull/435))\n"

	if got != want {
		t.Errorf("Render() =\n%q\nwant\n%q", got, want)
	}

	// A silent type contributes no entry, and its heading never appears.
	if strings.Contains(got, "tidy up") {
		t.Error("a chore reached the changelog")
	}
}

// A release over one nobody received says so before anything else, and
// says it where no entry follows: its whole content can be the base's.
func TestRenderNamesAnUnpublishedBase(t *testing.T) {
	const head = "## [0.28.1](https://example.test/o/r/compare/v0.28.0...v0.28.1) - 2026-11-22\n" +
		"\n`v0.28.0` was tagged and never published. This release carries what it held.\n"

	for _, tc := range []struct{ name, message, want string }{
		{name: "a range with no entry", message: "chore(canon): update the pin", want: head},
		{name: "a range with one", message: "fix: repair it", want: head + "\n### Fixed\n\n- repair it\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := testNotes(t).Render(&derive.Release{
				Version: mustVersion(t, "0.28.1"), Previous: mustVersion(t, "0.28.0"), Unpublished: "v0.28.0",
				TagPrefix: "v", Date: "2026-11-22",
			}, parseAll(t, tc.message))
			if err != nil || got != tc.want {
				t.Errorf("Render() =\n%s\n%v\nwant\n%s", got, err, tc.want)
			}
		})
	}
}

// A break rendered identically to a feature loses the one fact a reader
// most needs, so it stands under a heading of its own.
func TestRenderLiftsBreakingChanges(t *testing.T) {
	got, err := testNotes(t).Render(&derive.Release{
		Version:   mustVersion(t, "2.0.0"),
		Previous:  mustVersion(t, "1.9.0"),
		TagPrefix: "v",
		Date:      "2026-08-16",
	}, parseAll(t,
		"feat: an ordinary feature",
		"feat!: a breaking feature",
		"docs: a note\n\nBREAKING CHANGE: even a note can break",
		"feat: one flag (#12)\n\nBREAKING CHANGE: the old flag\n- and its alias -\nare gone.",
		"docs: a footer of spaces\n\nBREAKING CHANGE:   ",
	))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	// Breaking is ordered first, so it precedes Added.
	breaking := strings.Index(got, "### Breaking")
	added := strings.Index(got, "### Added")

	if breaking < 0 || added < 0 || breaking > added {
		t.Fatalf("Render() =\n%s\nwant Breaking before Added", got)
	}

	for _, want := range []string{
		"- a breaking feature\n",
		"- even a note can break\n",
		// The commit body's wrap is not the sentence's: one entry, one line.
		"- the old flag - and its alias - are gone. ([#12](https://example.test/o/r/pull/12))\n",
		// A footer that says nothing leaves the subject to serve.
		"- a footer of spaces\n",
		"- an ordinary feature\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("Render() =\n%s\nwant it to contain %q", got, want)
		}
	}

	// A break "!" alone declares has one text, so it is lifted OUT of
	// Added and not copied into both.
	if strings.Count(got, "a breaking feature") != 1 {
		t.Error("a breaking change rendered in two groups")
	}
}

func TestRenderFirstRelease(t *testing.T) {
	got, err := testNotes(t).Render(&derive.Release{
		Version:   mustVersion(t, "0.1.0"),
		TagPrefix: "v",
		Date:      "2026-08-16",
	}, parseAll(t, "feat: the first thing"))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	// Nothing to compare against, so the heading links the release.
	if !strings.HasPrefix(got, "## [0.1.0](https://example.test/o/r/releases/tag/v0.1.0) - 2026-08-16\n") {
		t.Errorf("Render() =\n%s\nwant a release link, not a compare link", got)
	}
}

// Every link is optional: an unconfigured prefix renders plain text
// rather than a broken href.
func TestRenderWithoutLinks(t *testing.T) {
	n, err := derive.NewNotes(&derive.NotesOptions{
		Groups: map[string]string{"fix": "Fixed"},
		Order:  []string{"Fixed"},
	})
	if err != nil {
		t.Fatalf("NewNotes: %v", err)
	}

	got, err := n.Render(&derive.Release{
		Version:   mustVersion(t, "1.0.1"),
		Previous:  mustVersion(t, "1.0.0"),
		TagPrefix: "v",
		Date:      "2026-08-16",
	}, parseAll(t, "fix: repair it (#7)", "fix: repair another thing"))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	want := "## 1.0.1 - 2026-08-16\n\n### Fixed\n\n- repair it (#7)\n- repair another thing\n"
	if got != want {
		t.Errorf("Render() =\n%q\nwant\n%q", got, want)
	}
}

// With no breaking heading, a breaking commit stays in its type's group,
// whichever way it declared the break; with no compare prefix, a release
// that has a predecessor links itself.
func TestRenderWithoutBreakingGroupOrCompareURL(t *testing.T) {
	n, err := derive.NewNotes(&derive.NotesOptions{
		Groups:     map[string]string{"feat": "Added"},
		Order:      []string{"Added"},
		ReleaseURL: "https://example.test/o/r/releases/tag/",
	})
	if err != nil {
		t.Fatalf("NewNotes: %v", err)
	}

	got, err := n.Render(&derive.Release{
		Version:   mustVersion(t, "2.0.0"),
		Previous:  mustVersion(t, "1.0.0"),
		TagPrefix: "v",
		Date:      "2026-08-16",
	}, parseAll(t,
		"feat: a new flag\n\nBREAKING CHANGE: the old flag is gone",
		"feat!: a new verb",
	))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	want := "## [2.0.0](https://example.test/o/r/releases/tag/v2.0.0) - 2026-08-16\n" +
		"\n### Added\n\n- a new flag\n- a new verb\n"
	if got != want {
		t.Errorf("Render() =\n%q\nwant\n%q", got, want)
	}
}

// Rendering must not depend on map iteration: Go randomises it, and a
// changelog whose sections shuffle between runs cannot be diffed or
// reproduced. Rendering the same input repeatedly is how that shows.
func TestRenderIsDeterministic(t *testing.T) {
	n := testNotes(t)
	rel := &derive.Release{
		Version:   mustVersion(t, "1.1.0"),
		Previous:  mustVersion(t, "1.0.0"),
		TagPrefix: "v",
		Date:      "2026-08-16",
	}
	commits := parseAll(t,
		"feat: one", "fix: two", "docs: three", "perf: four", "feat!: five",
	)

	first, err := n.Render(rel, commits)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	for range 24 {
		again, renderErr := n.Render(rel, commits)
		if renderErr != nil {
			t.Fatalf("Render: %v", renderErr)
		}

		if again != first {
			t.Fatalf("Render() is not deterministic:\n%s\nvs\n%s", first, again)
		}
	}
}

func TestRenderNoEntries(t *testing.T) {
	got, err := testNotes(t).Render(&derive.Release{
		Version:   semver.New(1, 0, 1, "", ""),
		Previous:  semver.New(1, 0, 0, "", ""),
		TagPrefix: "v",
		Date:      "2026-08-16",
	}, parseAll(t, "chore: tidy"))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	// The heading still renders — the release happened — but no empty
	// section is invented beneath it.
	if strings.Contains(got, "###") {
		t.Errorf("Render() =\n%s\nwant no section headings", got)
	}
}

// TestRenderScopedGroups: a scoped key wins over the bare type, so
// dependency bumps carry a heading while bare chores (release
// commits, pin bumps) stay out of the notes — the split type-only
// grouping cannot express.
func TestRenderScopedGroups(t *testing.T) {
	n, err := derive.NewNotes(&derive.NotesOptions{
		Groups: map[string]string{
			"feat":        "Added",
			"chore(deps)": "Dependencies",
		},
		Order:         []string{"Breaking", "Added", "Dependencies"},
		BreakingGroup: "Breaking",
		CompareURL:    "https://example.test/o/r/compare/",
		ReleaseURL:    "https://example.test/o/r/releases/tag/",
		PullURL:       "https://example.test/o/r/pull/",
	})
	if err != nil {
		t.Fatalf("NewNotes: %v", err)
	}

	got, err := n.Render(&derive.Release{
		Version:   mustVersion(t, "1.1.0"),
		Previous:  mustVersion(t, "1.0.0"),
		TagPrefix: "v",
		Date:      "2026-08-18",
	}, parseAll(t,
		"feat: add the widget (#1)",
		"chore(deps): update example to v2 (#2)",
		"chore: release v1.1.0 (#3)",
		"chore(canon): bump the self-pin (#4)",
	))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	want := "## [1.1.0](https://example.test/o/r/compare/v1.0.0...v1.1.0) - 2026-08-18\n" +
		"\n### Added\n\n- add the widget ([#1](https://example.test/o/r/pull/1))\n" +
		"\n### Dependencies\n\n- update example to v2 ([#2](https://example.test/o/r/pull/2))\n"
	if got != want {
		t.Errorf("Render() =\n%s\nwant\n%s", got, want)
	}
}

// What one entry says and where it stands: its scope, its text, its
// place under the heading and the pull requests it carries. Every row
// asserts the whole of what renders beneath the version line, so an entry
// out of order, doubled or under another heading fails it.
func TestRenderEntries(t *testing.T) {
	const pull = "https://example.test/o/r/pull/"

	for _, tc := range []struct {
		name    string
		commits []string
		want    string
	}{
		{
			name:    "a scoped commit prints its scope",
			commits: []string{"fix(cli): skip a leading end-of-options marker (#336)"},
			want: "\n### Fixed\n\n" +
				"- **cli:** skip a leading end-of-options marker ([#336](" + pull + "336))\n",
		},
		{
			name:    "an unscoped commit prints none",
			commits: []string{"fix: close the file", "fix(cli): read the flag"},
			want:    "\n### Fixed\n\n- close the file\n- **cli:** read the flag\n",
		},
		{
			name:    "a scope that chose the heading is not printed",
			commits: []string{"fix(deps): update example to v2", "fix(cli): read the flag"},
			want: "\n### Fixed\n\n- **cli:** read the flag\n" +
				"\n### Dependencies\n\n- update example to v2\n",
		},
		// The breaking heading is not the scope's: nothing above the entry
		// says which part broke.
		{
			name:    "a break under a scoped key prints its scope",
			commits: []string{"fix(deps)!: require example v2"},
			want:    "\n### Breaking\n\n- **deps:** require example v2\n",
		},
		{
			name: "entries are ordered by scope, unscoped first, landing order within one",
			commits: []string{
				"fix(normalize): z landed first",
				"fix(cli): y landed second",
				"fix: x landed third",
				"fix(normalize): a landed fourth",
				"fix: b landed fifth",
				"fix(cli): c landed sixth",
			},
			want: "\n### Fixed\n\n" +
				"- x landed third\n" +
				"- b landed fifth\n" +
				"- **cli:** y landed second\n" +
				"- **cli:** c landed sixth\n" +
				"- **normalize:** z landed first\n" +
				"- **normalize:** a landed fourth\n",
		},
		{
			name: "a release note is the entry's text",
			commits: []string{
				"fix(cli): read ranges through one grammar (#335)\n\nWhy it was two.\n\n" +
					"Release-Note: a range inside a set is no longer refused.\n" +
					"Signed-off-by: A Person <a@example.com>",
			},
			want: "\n### Fixed\n\n" +
				"- **cli:** a range inside a set is no longer refused. ([#335](" + pull + "335))\n",
		},
		{
			name:    "a release note on several lines is one line",
			commits: []string{"fix: a subject\n\nRelease-Note: a range\n- inside   a set -\n\tis read."},
			want:    "\n### Fixed\n\n- a range - inside a set - is read.\n",
		},
		{
			name: "an entry whose subject holds a carriage return is one line",
			commits: []string{
				"fix(cli\rx): one thing\r## [9.9.9] - forged\r\rBREAKING CHANGE: the flag is gone",
			},
			want: "\n### Fixed\n\n" +
				"- **cli x:** one thing ## [9.9.9] - forged BREAKING CHANGE: the flag is gone\n",
		},
		{
			name:    "the spaces before a pull request number are not the text's",
			commits: []string{"fix: close the file   (#12)"},
			want:    "\n### Fixed\n\n- close the file ([#12](" + pull + "12))\n",
		},
		{
			name:    "a footer's escape sequence is a space",
			commits: []string{"fix: a subject\n\nRelease-Note: a\x1b[31m red\x1b[0m word"},
			want:    "\n### Fixed\n\n- a [31m red [0m word\n",
		},
		{
			name: "a breaking commit prints its note under its type and its break under Breaking",
			commits: []string{
				"feat: one flag (#1)\n\nRelease-Note: there is one flag.\nBREAKING CHANGE: the old flag is gone.",
				"feat(cli): one verb\n\nBREAKING CHANGE: the old verb is gone.\nRelease-Note: there is one verb.",
				"fix(cli): one range\n\nBREAKING CHANGE:\n  the old range\n  is gone.",
			},
			want: "\n### Breaking\n\n" +
				"- the old flag is gone. ([#1](" + pull + "1))\n" +
				"- **cli:** the old verb is gone.\n" +
				"- **cli:** the old range is gone.\n" +
				"\n### Added\n\n" +
				"- there is one flag. ([#1](" + pull + "1))\n" +
				"- **cli:** there is one verb.\n" +
				"\n### Fixed\n\n- **cli:** one range\n",
		},
		{
			name: "each breaking footer is an entry",
			commits: []string{
				"feat(cli)!: one flag (#1)\n\nBREAKING CHANGE: the old flag is gone.\n" +
					"BREAKING CHANGE:   \nBREAKING-CHANGE: the config key is renamed.",
			},
			want: "\n### Breaking\n\n" +
				"- **cli:** the old flag is gone. ([#1](" + pull + "1))\n" +
				"- **cli:** the config key is renamed. ([#1](" + pull + "1))\n" +
				"\n### Added\n\n- **cli:** one flag ([#1](" + pull + "1))\n",
		},
		// The scoped key chose the heading of the commit's own entry and
		// not the breaking one.
		{
			name:    "a break footer under a scoped key prints its scope, the commit's own entry none",
			commits: []string{"fix(deps): update example to v2\n\nBREAKING CHANGE: example v1 is refused."},
			want: "\n### Breaking\n\n- **deps:** example v1 is refused.\n" +
				"\n### Dependencies\n\n- update example to v2\n",
		},
		{
			name: "a silent type prints its break and nothing else",
			commits: []string{
				"chore: tidy\n\nRelease-Note: tidied.\nBREAKING CHANGE:\n  the old flag is gone.",
			},
			want: "\n### Breaking\n\n- the old flag is gone.\n",
		},
		{
			name:    "a break declared by ! alone takes its release note",
			commits: []string{"feat!: one flag\n\nRelease-Note: the old flag is gone."},
			want:    "\n### Breaking\n\n- the old flag is gone.\n",
		},
		{
			name:    "a breaking footer of spaces leaves the release note",
			commits: []string{"feat: one flag\n\nBREAKING CHANGE:   \nRelease-Note: the old flag is gone."},
			want:    "\n### Breaking\n\n- the old flag is gone.\n",
		},
		{
			name: "a release-note token is matched without case",
			commits: []string{
				"fix: a subject\n\nrelease-note: said in lower case.",
				"fix: a subject\n\nRELEASE-NOTE: said in upper case.",
			},
			want: "\n### Fixed\n\n- said in lower case.\n- said in upper case.\n",
		},
		{
			name:    "an empty release note leaves the subject",
			commits: []string{"fix(cli): read the flag\n\nRelease-Note:   "},
			want:    "\n### Fixed\n\n- **cli:** read the flag\n",
		},
		{
			name: "each release note is an entry",
			commits: []string{
				"fix(cli): a subject (#1)\n\nRelease-Note:   \nRefs: #1\n" +
					"Release-Note: the first.\nRelease-Note:\n  the second.",
				"fix(cli): another subject (#2)\n\nRelease-Note: the second.",
			},
			want: "\n### Fixed\n\n" +
				"- **cli:** the first. ([#1](" + pull + "1))\n" +
				"- **cli:** the second. ([#1](" + pull + "1), [#2](" + pull + "2))\n",
		},
		// Silence is the type's, and a note does not lift it.
		{
			name:    "a release note gives a silent type no entry",
			commits: []string{"chore: tidy\n\nRelease-Note: tidied.", "fix(cli): read the flag"},
			want:    "\n### Fixed\n\n- **cli:** read the flag\n",
		},
		{
			name: "identical entries render once with every pull request",
			commits: []string{
				"fix(deps): lock file maintenance (#9)",
				"fix(deps): update example to v2 (#10)",
				"fix(deps): lock file maintenance (#11)",
				"fix(deps): lock file maintenance",
				"fix(deps): lock file maintenance (#2)",
				"fix(deps): update example to v2 (#12)",
			},
			want: "\n### Dependencies\n\n" +
				"- lock file maintenance ([#9](" + pull + "9), [#11](" + pull + "11), [#2](" + pull + "2))\n" +
				"- update example to v2 ([#10](" + pull + "10), [#12](" + pull + "12))\n",
		},
		{
			name:    "one pull request is linked once",
			commits: []string{"fix: repair it (#7)", "fix: repair it (#7)"},
			want:    "\n### Fixed\n\n- repair it ([#7](" + pull + "7))\n",
		},
		// Same text about two parts, or under two headings, is two facts.
		{
			name: "entries that differ in scope or heading stay apart",
			commits: []string{
				"fix(cli): one name (#1)",
				"fix: one name (#2)",
				"feat: one name (#3)",
				"fix(normalize): one name (#4)",
			},
			want: "\n### Added\n\n- one name ([#3](" + pull + "3))\n" +
				"\n### Fixed\n\n" +
				"- one name ([#2](" + pull + "2))\n" +
				"- **cli:** one name ([#1](" + pull + "1))\n" +
				"- **normalize:** one name ([#4](" + pull + "4))\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, err := derive.NewNotes(&derive.NotesOptions{
				Groups:        map[string]string{"feat": "Added", "fix": "Fixed", "fix(deps)": "Dependencies"},
				Order:         []string{"Breaking", "Added", "Fixed", "Dependencies"},
				BreakingGroup: "Breaking",
				PullURL:       pull,
			})
			if err != nil {
				t.Fatalf("NewNotes: %v", err)
			}

			got, err := n.Render(&derive.Release{
				Version: mustVersion(t, "1.1.0"),
				Date:    "2026-12-25",
			}, parseAll(t, tc.commits...))
			if err != nil {
				t.Fatalf("Render: %v", err)
			}

			if want := "## 1.1.0 - 2026-12-25\n" + tc.want; got != want {
				t.Errorf("Render() =\n%s\nwant\n%s", got, want)
			}
		})
	}
}

// What a release says of a record that lost lines: a measurement a
// reader can repeat, so it stands whatever the commits said, after all of
// them, and the path is printed as the tree holds it. Every row asserts
// the whole of what renders beneath the version line.
func TestRenderRecordEntries(t *testing.T) {
	const recorded = " lines v1.0.0 recorded are changed or gone\n"

	for _, tc := range []struct {
		name    string
		commits []string
		records []derive.Record
		want    string
	}{
		{
			name: "a record that lost lines is an entry under Breaking after the commits'",
			commits: []string{
				"feat(cli)!: one verb",
				"fix: one range\n\nBREAKING CHANGE: the old range is gone.",
			},
			records: []derive.Record{{Path: "api/v1.txt", Recorded: 104, Lost: 19}},
			want: "\n### Breaking\n\n- the old range is gone.\n- **cli:** one verb\n" +
				"- `api/v1.txt`: 19 of the 104" + recorded +
				"\n### Fixed\n\n- one range\n",
		},
		{
			name:    "two records print in path order",
			commits: []string{"fix: a thing"},
			records: []derive.Record{{Path: "a.txt", Recorded: 2, Lost: 1}, {Path: "b.txt", Recorded: 1, Lost: 1}},
			want: "\n### Breaking\n\n- `a.txt`: 1 of the 2" + recorded + "- `b.txt`: 1 of the 1" + recorded +
				"\n### Fixed\n\n- a thing\n",
		},
		{
			name:    "a record that lost nothing prints nothing",
			commits: []string{"fix: a thing"},
			records: []derive.Record{{Path: "a.txt", Recorded: 2}},
			want:    "\n### Fixed\n\n- a thing\n",
		},
		{
			name:    "a path holding a newline is one line",
			records: []derive.Record{{Path: "a\n## b.txt", Recorded: 2, Lost: 1}},
			want:    "\n### Breaking\n\n- `a ## b.txt`: 1 of the 2" + recorded,
		},
		{
			name:    "a path holding __ is printed as it is",
			records: []derive.Record{{Path: "web/__snapshots__/a.json", Recorded: 2, Lost: 1}},
			want:    "\n### Breaking\n\n- `web/__snapshots__/a.json`: 1 of the 2" + recorded,
		},
		{
			name:    "a path holding a backtick takes a longer fence",
			records: []derive.Record{{Path: "a``b`c.txt", Recorded: 2, Lost: 1}},
			want:    "\n### Breaking\n\n- ```a``b`c.txt```: 1 of the 2" + recorded,
		},
		{
			name: "a path ending in a backtick is padded",
			records: []derive.Record{
				{Path: "a.txt`", Recorded: 2, Lost: 1},
				{Path: "`b.txt", Recorded: 2, Lost: 1},
			},
			want: "\n### Breaking\n\n- `` a.txt` ``: 1 of the 2" + recorded + "- `` `b.txt ``: 1 of the 2" + recorded,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := testNotes(t).Render(&derive.Release{
				Version: mustVersion(t, "2.0.0"), Previous: mustVersion(t, "1.0.0"), TagPrefix: "v",
				Date: "2026-12-25", Records: tc.records,
			}, parseAll(t, tc.commits...))
			if err != nil {
				t.Fatalf("Render: %v", err)
			}

			want := "## [2.0.0](https://example.test/o/r/compare/v1.0.0...v2.0.0) - 2026-12-25\n" + tc.want
			if got != want {
				t.Errorf("Render() =\n%s\nwant\n%s", got, want)
			}
		})
	}
}

// Which footers the notes print, by token alone: each token matched as
// its own rule matches it.
func TestPrints(t *testing.T) {
	for _, tc := range []struct {
		line string
		want bool
	}{
		{"BREAKING CHANGE: a break", true},
		{"BREAKING-CHANGE: a break", true},
		{"breaking-change: not uppercase", false},
		{"Release-Note: a note", true},
		{"release-note: a note", true},
		{"Release-Notes: another token", false},
		{"Signed-off-by: A Person <a@example.com>", false},
	} {
		t.Run(tc.line, func(t *testing.T) {
			footers := parseAll(t, "fix: a thing\n\n"+tc.line)[0].Footers()
			if len(footers) != 1 {
				t.Fatalf("Footers() = %v, want one", footers)
			}

			if got := derive.Prints(footers[0]); got != tc.want {
				t.Errorf("Prints() = %v, want %v", got, tc.want)
			}
		})
	}
}
