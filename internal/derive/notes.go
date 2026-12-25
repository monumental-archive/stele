// Release notes: the Keep a Changelog section a release adds to its
// changelog, rendered from the same commits that decided its version.
//
// A FIXED shape with named knobs, deliberately, and not a template
// engine. Every widely used release tool in this space — release-please,
// semantic-release, changesets, goreleaser — ships one format and
// configures it; git-cliff's templating is the outlier, and the template
// it is usually configured with reproduces exactly the standard shape.
//
// The reason that matters here is specific to an evidence tool: a
// changelog rendered from an arbitrary template is prose nothing can
// check. A known shape is a document a verifier can later hold against
// the commits it claims to describe. That is the difference between
// output and evidence, and it is worth more than the ability to make a
// changelog look different.

package derive

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Masterminds/semver/v3"

	"github.com/monumental-archive/stele/internal/convcommit"
)

// GitHub's squash merge appends the pull request number to the subject,
// and it is the only record of that number in a repository that has not
// been asked to network. Extracted rather than left in the text, so the
// number appears once — as a link — instead of twice.
var prSuffixRE = regexp.MustCompile(`\s*\(#(\d+)\)$`)

// releaseNoteToken is the footer that says, for whoever uses the
// software, what a commit changed for them. The subject cannot: it is
// written for the maintainer, in the columns a subject has.
const releaseNoteToken = "Release-Note"

// NotesOptions is the whole configurable surface: which commit type
// lands under which heading, the order headings appear in, and the URL
// prefixes links are built from.
//
// URL PREFIXES rather than templates. A prefix composes for any forge —
// GitHub's ".../compare/" and GitLab's ".../-/compare/" differ only in
// the prefix — and it cannot be malformed the way a template with
// placeholders can. Leaving one empty renders that link as plain text
// rather than a broken href.
type NotesOptions struct {
	// Groups maps a commit type to its heading. A type with no heading
	// contributes no entry, which is how the silent types stay out of a
	// changelog without a second list to disagree with the first.
	//
	// A type MAPPED TO THE EMPTY HEADING is declared silence: the entry
	// exists so a scoped key can silence exactly its scope while the bare
	// type keeps a heading — chore(canon) silent, chore under
	// Miscellaneous. Without it, silence is only expressible by not
	// mapping, which silences the whole bare type. Absent and
	// declared-silent render identically; they differ in what they claim,
	// and the scoped-over-bare lookup is where the claim matters.
	Groups map[string]string

	// Order lists headings in the order they render. Rendering must not
	// depend on map iteration: Go randomises it, and a changelog whose
	// sections shuffle between runs cannot be diffed, reviewed, or
	// reproduced.
	Order []string

	// BreakingGroup heads what broke, which stands apart from what each
	// type's group says changed. A break rendered identically to a feature
	// is the one fact a reader most needs and cannot recover; Keep a
	// Changelog has no group for it, so this one is named here.
	BreakingGroup string

	// CompareURL is the prefix a "<previous>...<version>" range appends
	// to. ReleaseURL is the prefix a lone tag appends to, used for a
	// first release, which has nothing to compare against.
	CompareURL string
	ReleaseURL string

	// PullURL is the prefix a pull request number appends to.
	PullURL string
}

// Notes renders release notes under one set of conventions.
type Notes struct {
	opts  NotesOptions
	valid bool
}

// NewNotes validates the conventions.
//
// A heading that no ordering mentions is refused rather than appended at
// the end: silently ordering it last is a decision nobody made, and it
// would move the day another heading is added.
func NewNotes(opts *NotesOptions) (Notes, error) {
	ordered := make(map[string]bool, len(opts.Order))

	for _, heading := range opts.Order {
		//mutants:equivalent conditional_binary 6 == <= no string sorts before the empty one
		if heading == "" {
			return Notes{}, errors.New("derive: an empty heading cannot be ordered")
		}

		if ordered[heading] {
			return Notes{}, fmt.Errorf("derive: heading %q is ordered twice", heading)
		}

		ordered[heading] = true
	}

	for typ, heading := range opts.Groups {
		// Declared silence, not a forgotten value: mapping a type to the
		// empty heading says "this type writes no entry" — it needs no
		// place in the ordering because it renders nothing.
		//mutants:equivalent conditional_binary 6 != > no string sorts before the empty one
		if heading != "" && !ordered[heading] {
			return Notes{}, fmt.Errorf("derive: heading %q for type %q appears in no ordering", heading, typ)
		}
	}

	//mutants:equivalent conditional_binary 5 != > no string sorts before the empty one
	if opts.BreakingGroup != "" && !ordered[opts.BreakingGroup] {
		return Notes{}, fmt.Errorf("derive: breaking heading %q appears in no ordering", opts.BreakingGroup)
	}

	return Notes{opts: *opts, valid: true}, nil
}

// Release is what one rendered section describes.
type Release struct {
	// Version is the release being described.
	Version *semver.Version

	// Previous is the release before it, nil for a first release.
	Previous *semver.Version

	// TagPrefix spells both versions as the repository tags them.
	TagPrefix string

	// Date is the release date, already formatted. Supplied rather than
	// read from a clock: a renderer that reads the time renders a
	// different document every run, and this one must be reproducible
	// from its inputs alone.
	Date string

	// Records are the compatibility records the release was measured
	// against. One that lost lines is a break the notes state, so they
	// need a breaking heading to state it under.
	Records []Record
}

// entry is one rendered line: the part of the repository it is about,
// what it says, and the pull requests that said it, in landing order.
// The scope is empty when the commit named none, and when the heading
// above the entry already says it.
type entry struct {
	scope string
	text  string
	prs   []string
}

// Render writes the release notes for one version.
func (n *Notes) Render(rel Release, commits []convcommit.Commit) (string, error) {
	if !n.valid {
		return "", errors.New("derive: notes conventions were not built by NewNotes")
	}

	if rel.Version == nil {
		return "", errors.New("derive: no version to render notes for")
	}

	grouped := n.group(commits)

	for i := range rel.Records {
		if record := &rel.Records[i]; record.broken() {
			grouped[n.opts.BreakingGroup] = append(grouped[n.opts.BreakingGroup], recordEntry(rel, record))
		}
	}

	var b strings.Builder

	b.WriteString(n.heading(rel))

	for _, headline := range n.opts.Order {
		entries, found := grouped[headline]
		if !found {
			continue // an empty section says nothing and reads as an omission
		}

		fmt.Fprintf(&b, "\n### %s\n\n", headline)

		for _, e := range entries {
			b.WriteString(n.line(e))
		}
	}

	return b.String(), nil
}

// group sorts the commits' entries under their headings. A commit has
// entries of its own, which say what changed, and an entry for each break
// its footers describe, which say what broke: two facts for two readers,
// so the second stand under the breaking heading beside the first under
// their type's. Entries under a heading are ordered by scope, the
// unscoped first, so what a release changed in one part reads together;
// within a scope they keep the order the commits landed — the history's
// own order, not one this package invents.
//
// A type with no heading, absent or declared, groups under the empty
// one, which NewNotes lets no ordering hold: it renders nothing.
func (n *Notes) group(commits []convcommit.Commit) map[string][]entry {
	grouped := make(map[string][]entry, len(n.opts.Order))

	for i := range commits {
		commit := &commits[i]

		// The pull request number lives in the subject whatever an entry
		// ends up saying, so it is taken from there in every case.
		subject := splitPR(commit.Description())
		subject.scope = commit.Scope()

		own := each(subject, releaseNotes(commit))
		//mutants:equivalent conditional_binary 6 == <= no length is negative
		if len(own) == 0 {
			own = []entry{subject}
		}

		// A scoped key wins over the bare type, so `chore(deps)` can
		// carry a heading while bare `chore` stays out of the notes —
		// the release-commit/dependency-bump split every changelog
		// convention wants and type-only grouping cannot express.
		headline, scoped := n.opts.Groups[commit.Type()+"("+commit.Scope()+")"]
		if !scoped {
			headline = n.opts.Groups[commit.Type()]
		}

		// Over unmapped and declared-silent types alike: silence is about
		// noise, and a breaking change is never noise. A convention that
		// could silence a break would hide the one fact a reader most
		// needs and cannot recover.
		//mutants:equivalent conditional_binary 29 != > no string sorts before the empty one
		if commit.IsBreaking() && n.opts.BreakingGroup != "" {
			breaks := each(subject, commit.Breaks())

			// No footer says what broke, so what changed is all there is
			// to say of it.
			//mutants:equivalent conditional_binary 7 == <= no length is negative
			if len(breaks) == 0 {
				headline, scoped = n.opts.BreakingGroup, false
			}

			grouped[n.opts.BreakingGroup] = merge(grouped[n.opts.BreakingGroup], breaks...)
		}

		if scoped {
			for j := range own {
				own[j].scope = "" // it chose the heading, which already says it
			}
		}

		grouped[headline] = merge(grouped[headline], own...)
	}

	for _, entries := range grouped {
		slices.SortStableFunc(entries, func(a, b entry) int { return cmp.Compare(a.scope, b.scope) })
	}

	return grouped
}

// each makes an entry of every value that says something, in the order
// given. All of them carry the scope and the pull request of about, the
// commit they speak for.
func each(about entry, values []string) []entry {
	var entries []entry

	for _, value := range values {
		text := oneLine(value)
		//mutants:equivalent conditional_binary 6 != > no string sorts before the empty one
		if text != "" {
			entries = append(entries, entry{scope: about.scope, text: text, prs: about.prs})
		}
	}

	return entries
}

// merge adds entries to those under one heading. An entry that says what
// an earlier one said, about the same part, is that entry again: the
// reader learns nothing from the second line but its pull request, so
// that is what the first one gains.
func merge(entries []entry, added ...entry) []entry {
	for _, e := range added {
		at := slices.IndexFunc(entries, func(said entry) bool {
			return said.scope == e.scope && said.text == e.text
		})
		if at < 0 {
			entries = append(entries, e)

			continue
		}

		for _, pr := range e.prs {
			if !slices.Contains(entries[at].prs, pr) {
				entries[at].prs = append(entries[at].prs, pr)
			}
		}
	}

	return entries
}

// releaseNotes reads the value of every Release-Note footer the commit
// has, in the order written. The token is matched without case, as git
// matches a trailer's.
func releaseNotes(commit *convcommit.Commit) []string {
	var notes []string

	for _, footer := range commit.Footers() {
		if strings.EqualFold(footer.Token(), releaseNoteToken) {
			notes = append(notes, footer.Value())
		}
	}

	return notes
}

// recordEntry says what a record lost since the last release. It stands
// after every commit's entry and is never merged into one: it is a
// measurement, which a reader can repeat between the two tags whether or
// not a commit described the break.
func recordEntry(rel Release, record *Record) entry {
	return entry{text: fmt.Sprintf("%s: %d of the %d lines %s recorded are changed or gone",
		codeSpan(oneLine(record.Path)), record.Lost, record.Recorded, Tag(rel.TagPrefix, rel.Previous))}
}

// codeSpan is text as a Markdown code span, in which nothing is markup.
// The fence is CommonMark's: longer than any run of backticks in the
// text, and set off by a space where the text begins or ends with one,
// which the span strips.
func codeSpan(text string) string {
	fence := "`"
	for strings.Contains(text, fence) {
		fence += "`"
	}

	if strings.HasPrefix(text, "`") || strings.HasSuffix(text, "`") {
		text = " " + text + " "
	}

	return fence + text + fence
}

// oneLine joins a footer's value into the one line an entry is, every run
// of whitespace one space: the value's line breaks are the commit body's
// layout, and a line starting in column 0 can be read as Markdown
// structure. A value of whitespace alone says nothing, and is empty.
func oneLine(value string) string {
	return strings.Join(strings.Fields(value), " ")
}

// heading renders the version line: a compare link when there is a
// previous release to compare against, a release link when there is not.
func (n *Notes) heading(rel Release) string {
	tag := rel.TagPrefix + rel.Version.String()

	prefix, target := n.opts.ReleaseURL, tag

	//mutants:equivalent conditional_binary 28 != > no string sorts before the empty one
	if rel.Previous != nil && n.opts.CompareURL != "" {
		prefix, target = n.opts.CompareURL, rel.TagPrefix+rel.Previous.String()+"..."+tag
	}

	//mutants:equivalent conditional_binary 5 == <= no string sorts before the empty one
	if prefix == "" {
		return fmt.Sprintf("## %s - %s\n", rel.Version, rel.Date)
	}

	return fmt.Sprintf("## [%s](%s) - %s\n", rel.Version, prefix+target, rel.Date)
}

// line renders one entry: its scope when it has one, its text, and its
// pull requests when it carries any.
func (n *Notes) line(e entry) string {
	text := e.text

	//mutants:equivalent conditional_binary 5 != > no string sorts before the empty one
	if e.scope != "" {
		text = "**" + e.scope + ":** " + text
	}

	//mutants:equivalent conditional_binary 5 == <= no length is negative
	if len(e.prs) == 0 {
		return "- " + text + "\n"
	}

	links := make([]string, len(e.prs))
	for i, pr := range e.prs {
		links[i] = n.pull(pr)
	}

	return fmt.Sprintf("- %s (%s)\n", text, strings.Join(links, ", "))
}

// pull renders one pull request's number, linked when there is somewhere
// to point it.
func (n *Notes) pull(pr string) string {
	//mutants:equivalent conditional_binary 5 == <= no string sorts before the empty one
	if n.opts.PullURL == "" {
		return "#" + pr
	}

	return fmt.Sprintf("[#%s](%s)", pr, n.opts.PullURL+pr)
}

// splitPR separates a trailing "(#123)" from the description. Returning
// an entry rather than two bare strings: they are both strings in a fixed
// order, which is the pair a caller transposes without the compiler
// noticing.
func splitPR(description string) entry {
	m := prSuffixRE.FindStringSubmatch(description)
	if m == nil {
		return entry{text: description}
	}

	return entry{
		text: strings.TrimSpace(description[:len(description)-len(m[0])]),
		prs:  []string{m[1]},
	}
}
