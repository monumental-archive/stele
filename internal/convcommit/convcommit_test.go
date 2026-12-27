package convcommit_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/convcommit"
)

// Every refusal, one row each. A parser that accepts prose invents a
// commit type from any message containing a colon, and an invented type
// votes in the version decision.
func TestParseRefuses(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		why  string // what follows the sentinel's own words
	}{
		{"empty message", "", ""},
		{"prose with no colon", "update the readme", ""},
		{"merge commit", "Merge branch 'main' into topic", ""},
		{"colon with no space", "feat:no space after the colon", ""},
		{
			"revert of a conventional commit is prose", `Revert "feat: add a thing"`,
			`: type "Revert \"feat" is not a bare word`,
		},
		{"no description", "feat: ", ": no description after the type"},
		{"whitespace-only description", "feat:    ", ": no description after the type"},
		{"a description of control characters is none", "feat: \x00\x1b", ": no description after the type"},
		{"no type", "(api): add a thing", ": no type"},
		{"unclosed scope", "feat(api: add a thing", ": scope is not closed"},
		{"empty scope", "feat(): add a thing", ": scope is empty"},
		{"a scope of one no-break space is empty", "feat(\u00a0): add a thing", ": scope is empty"},
		{"nested parentheses in scope", "feat((api)): add a thing", ": scope contains parentheses"},
		{"type carries a space", "my feat: add a thing", `: type "my feat" is not a bare word`},
		{"type carries punctuation", "feat.: add a thing", `: type "feat." is not a bare word`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := convcommit.Parse(tc.in)
			if err == nil {
				t.Fatalf("Parse(%q) = %+v, want an error", tc.in, got)
			}

			if !errors.Is(err, convcommit.ErrNotConventional) {
				t.Errorf("Parse(%q) error = %v, want it to wrap ErrNotConventional", tc.in, err)
			}

			if want := "convcommit: message has no conventional commit header" + tc.why; err.Error() != want {
				t.Errorf("Parse(%q) error = %q, want %q", tc.in, err, want)
			}
		})
	}
}

// The spec's own header examples, plus the case rule (§15): type and
// scope are case-insensitive, so they are lowercased once here rather
// than compared case-insensitively at every later use.
func TestParseHeader(t *testing.T) {
	for _, tc := range []struct {
		name             string
		in               string
		typ, scope, desc string
		breaking         bool
	}{
		{
			name: "plain feat", in: "feat: allow provided config object to extend other configs",
			typ: "feat", desc: "allow provided config object to extend other configs",
		},
		{
			name: "scoped", in: "feat(lang): add Polish language",
			typ: "feat", scope: "lang", desc: "add Polish language",
		},
		{
			name: "breaking by bang", in: "feat!: send an email when a product is shipped",
			typ: "feat", desc: "send an email when a product is shipped", breaking: true,
		},
		{
			name: "breaking by bang, scoped", in: "feat(api)!: send an email when a product is shipped",
			typ: "feat", scope: "api", desc: "send an email when a product is shipped", breaking: true,
		},
		{
			name: "type is case-insensitive", in: "FEAT: shout",
			typ: "feat", desc: "shout",
		},
		{
			name: "scope is case-insensitive", in: "Fix(API): mixed case",
			typ: "fix", scope: "api", desc: "mixed case",
		},
		{
			name: "hyphenated type", in: "build-system: retune",
			typ: "build-system", desc: "retune",
		},
		{
			name: "a type may hold the first and last of each range", in: "az-AZ-09: retune",
			typ: "az-az-09", desc: "retune",
		},
		{
			name: "description may contain a colon", in: "docs: release: describe the phases",
			typ: "docs", desc: "release: describe the phases",
		},
		// A scope and a description are one line of text, whatever the
		// header holds: both are printed on lines that programs read.
		{
			name: "a lone carriage return in a scope is a space", in: "feat(x\rbreaking=true): y",
			typ: "feat", scope: "x breaking=true", desc: "y",
		},
		{
			name: "a lone carriage return in a description is a space", in: "fix: one thing\r## forged",
			typ: "fix", desc: "one thing ## forged",
		},
		{
			name: "a control character that is not whitespace is a space", in: "fix: one\x1cthing",
			typ: "fix", desc: "one thing",
		},
		{
			name: "a separator that is not a control character is a space", in: "feat: add\u2028the widget (#12)",
			typ: "feat", desc: "add the widget (#12)",
		},
		{
			name: "an escape sequence in a scope is a space", in: "feat(\x1b[31mx): y",
			typ: "feat", scope: "[31mx", desc: "y",
		},
		{
			name: "runs of whitespace in a description are one space", in: "fix: one \t thing  more",
			typ: "fix", desc: "one thing more",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := convcommit.Parse(tc.in)
			if err != nil {
				t.Fatalf("Parse(%q): %v", tc.in, err)
			}

			if got.Type() != tc.typ {
				t.Errorf("Type() = %q, want %q", got.Type(), tc.typ)
			}

			if got.Scope() != tc.scope {
				t.Errorf("Scope() = %q, want %q", got.Scope(), tc.scope)
			}

			if got.Description() != tc.desc {
				t.Errorf("Description() = %q, want %q", got.Description(), tc.desc)
			}

			if got.IsBreaking() != tc.breaking {
				t.Errorf("IsBreaking() = %v, want %v", got.IsBreaking(), tc.breaking)
			}

			if len(got.Footers()) != 0 {
				t.Errorf("Footers() = %v, want none for a header-only commit", got.Footers())
			}
		})
	}
}

// §12, §13 and §16: a break may be declared by "!" in the header or by a
// footer, and the footer token has two legal spellings. IsBreaking must
// answer the same for all of them — a reader that checks one mechanism
// ships a major change as a minor one. What broke is every breaking
// footer's own text, in the order written: "!" alone names nothing.
func TestBreakingIsEitherMechanism(t *testing.T) {
	for _, tc := range []struct {
		name     string
		in       string
		breaking bool
		breaks   []string
	}{
		{
			name:     "bang alone",
			in:       "chore!: drop support for Node 6",
			breaking: true,
		},
		{
			name:     "spaced footer token",
			in:       "chore: drop support for Node 6\n\nBREAKING CHANGE: use features unavailable in Node 6.",
			breaking: true,
			breaks:   []string{"use features unavailable in Node 6."},
		},
		{
			name:     "hyphenated footer token",
			in:       "chore: drop support for Node 6\n\nBREAKING-CHANGE: use features unavailable in Node 6.",
			breaking: true,
			breaks:   []string{"use features unavailable in Node 6."},
		},
		{
			name:     "both mechanisms agree",
			in:       "chore!: drop support for Node 6\n\nBREAKING CHANGE: node 6 is end of life.",
			breaking: true,
			breaks:   []string{"node 6 is end of life."},
		},
		{
			name:     "two breaking footers are two breaks",
			in:       "chore: drop Node\n\nBREAKING CHANGE: node 6 is gone.\nBREAKING-CHANGE: so is node 8.",
			breaking: true,
			breaks:   []string{"node 6 is gone.", "so is node 8."},
		},
		// What git stores of "BREAKING CHANGE: " and a newline: its
		// cleanup strips the space that ends the line.
		{
			name:     "a breaking token that ends its line, the text below",
			in:       "feat: replace the flag\n\nBREAKING CHANGE:\nthe old flag is gone",
			breaking: true,
			breaks:   []string{"the old flag is gone"},
		},
		{
			name:     "a hyphened breaking token that ends its line, the text indented",
			in:       "feat: replace the flag\n\nBREAKING-CHANGE:\n  the old flag is gone",
			breaking: true,
			breaks:   []string{"  the old flag is gone"},
		},
		{
			name:     "a blank breaking footer is a break that says nothing",
			in:       "feat: replace the flag\n\nBREAKING CHANGE:\n\nprose of no footer",
			breaking: true,
			breaks:   []string{""},
		},
		// §15's one exception: BREAKING CHANGE is the single
		// case-sensitive unit. A lowercase token is an ordinary footer,
		// and reading it as a break would let a typo mint a major.
		{
			name:     "lowercase footer token is not a declaration",
			in:       "chore: drop support for Node 6\n\nbreaking-change: not uppercase",
			breaking: false,
		},
		{
			name:     "mixed-case footer token is not a declaration",
			in:       "chore: drop support for Node 6\n\nBreaking-Change: not uppercase",
			breaking: false,
		},
		{
			name:     "no declaration at all",
			in:       "fix: a small thing\n\nRefs: #1",
			breaking: false,
		},
		{
			name:     "a token that sorts before the breaking ones is not one",
			in:       "fix: a small thing\n\nAcked-by: Z",
			breaking: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := convcommit.Parse(tc.in)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}

			if got.IsBreaking() != tc.breaking {
				t.Errorf("IsBreaking() = %v, want %v", got.IsBreaking(), tc.breaking)
			}

			if !slices.Equal(got.Breaks(), tc.breaks) {
				t.Errorf("Breaks() = %q, want %q", got.Breaks(), tc.breaks)
			}
		})
	}
}

// footer is what a caller reads of one trailer.
type footer struct{ token, value string }

// checkFooters holds a message to the footers it carries, every one of
// them, in the order written.
func checkFooters(t *testing.T, message string, want []footer) {
	t.Helper()

	commit, err := convcommit.Parse(message)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	got := make([]footer, 0, len(want))
	for _, f := range commit.Footers() {
		got = append(got, footer{f.Token(), f.Value()})
	}

	if !slices.Equal(got, want) {
		t.Errorf("Footers() = %q, want %q", got, want)
	}
}

// Where the footers begin: at the first line that is one. The prose
// before it, however many paragraphs, belongs to none.
func TestFootersFollowTheProse(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want []footer
	}{
		{
			name: "the spec's multi-paragraph worked example",
			in: `fix: prevent racing of requests

Introduce a request id and a reference to latest request. Dismiss
incoming responses other than from latest request.

Remove timeouts which were used to mitigate the racing issue but are
obsolete now.

Reviewed-by: Z
Refs: #123`,
			want: []footer{{"Reviewed-by", "Z"}, {"Refs", "#123"}},
		},
		{
			name: "prose alone",
			in:   "docs: a thing\n\nplain prose with no trailer lines at all",
		},
		// git hands back whatever the committer's platform wrote, and a
		// stray \r inside a line would silently stop it matching.
		{
			name: "CRLF line ends",
			in:   "fix: a thing\r\n\r\njust prose\r\n\r\nRefs: #9\r\nRelease-Note:\r\n  a note\r\n",
			want: []footer{{"Refs", "#9"}, {"Release-Note", "  a note"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) { checkFooters(t, tc.in, tc.want) })
	}
}

// What makes a line a footer, §8's two separators and the first of them
// as git stores it at the end of a line, and §10's rule that a value
// runs until the next token, across the newlines of its paragraph.
func TestFooterSeparatorsAndContinuation(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want []footer
	}{
		{
			name: "a value runs to the next token",
			in: "feat: a thing\n\nBREAKING CHANGE: the first line\nand a continuation line\n" +
				"Closes #17\nSigned-off-by: A Person <a@example.com>",
			want: []footer{
				{"BREAKING CHANGE", "the first line\nand a continuation line"},
				// The "#" belongs to the value: "Closes #17" refers to #17.
				{"Closes", "#17"},
				{"Signed-off-by", "A Person <a@example.com>"},
			},
		},
		{
			name: "a token that ends its line starts a footer",
			in:   "fix: a thing\n\nRelease-Note:\nthe first line\nand the second",
			want: []footer{{"Release-Note", "the first line\nand the second"}},
		},
		// The same message before git's cleanup and after it is the same
		// footer.
		{
			name: "a separator that ends its line says nothing of its own",
			in:   "fix: a thing\n\nRelease-Note: \nthe first line",
			want: []footer{{"Release-Note", "the first line"}},
		},
		{
			name: "a footer after a break ends the break's text",
			in:   "feat: a thing\n\nBREAKING CHANGE: a break.\nRelease-Note:\n  a note",
			want: []footer{{"BREAKING CHANGE", "a break."}, {"Release-Note", "  a note"}},
		},
		{
			name: "an indented token is a continuation",
			in:   "fix: a thing\n\nRelease-Note:\n  BREAKING CHANGE: quoted\n  Refs:",
			want: []footer{{"Release-Note", "  BREAKING CHANGE: quoted\n  Refs:"}},
		},
		{
			name: "a token with text straight after its colon is prose",
			in:   "fix: a thing\n\nhttp://example.test/a moved\n\nRelease-Note:\nhttp://example.test/b is new",
			want: []footer{{"Release-Note", "http://example.test/b is new"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) { checkFooters(t, tc.in, tc.want) })
	}
}

// A footer's value is one paragraph: a blank line ends it, and what
// stands after belongs to no footer until a line that is one. The rule is
// where a line stands, never what it says, so a separator a forge writes
// ahead of its own trailers and a line of prose are left out alike.
func TestFooterValueEndsAtABlankLine(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want []footer
	}{
		{
			name: "a separator and trailers after a breaking change",
			in: "feat: a thing\n\nBREAKING CHANGE: the first line\nand the second\n\n---------\n\n" +
				"Signed-off-by: A Person <a@example.com>\nCo-authored-by: B Person <b@example.com>\n",
			want: []footer{
				{"BREAKING CHANGE", "the first line\nand the second"},
				{"Signed-off-by", "A Person <a@example.com>"},
				{"Co-authored-by", "B Person <b@example.com>"},
			},
		},
		{
			name: "prose after a blank line",
			in:   "fix: a thing\n\nReviewed-by: Z\n\nprose of no footer\nover two lines",
			want: []footer{{"Reviewed-by", "Z"}},
		},
		{
			name: "a separator after a footer that is not breaking",
			in:   "fix: a thing\n\nRefs: #12\n\n---------\n\nSigned-off-by: A Person <a@example.com>",
			want: []footer{{"Refs", "#12"}, {"Signed-off-by", "A Person <a@example.com>"}},
		},
		{
			name: "a line of spaces is blank",
			in:   "fix: a thing\n\nRefs: #12\n  \nprose of no footer",
			want: []footer{{"Refs", "#12"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) { checkFooters(t, tc.in, tc.want) })
	}
}

// Which footers stand above each in its paragraph: what a caller needs to
// know that a footer's token line, and not a blank line, ended another's
// value. Every footer is asked, and one with none above it says nothing.
func TestFooterSaysWhatItFollows(t *testing.T) {
	brk := footer{"BREAKING CHANGE", "the flag is gone. In"}

	for _, tc := range []struct {
		name string
		in   string
		want [][]footer // one row for each footer
	}{
		{
			name: "a footer under a printed footer",
			in:   "feat: a thing\n\nBREAKING CHANGE: the flag is gone. In\nedtf-calendars: `CalendarError`.",
			want: [][]footer{nil, {brk}},
		},
		{
			name: "the same two with a blank line between",
			in:   "feat: a thing\n\nBREAKING CHANGE: the flag is gone. In\n\nedtf-calendars: `CalendarError`.",
			want: [][]footer{nil, nil},
		},
		{
			name: "a footer under an unprinted footer",
			in:   "fix: a thing\n\nRefs: #12\nReviewed-by: Z",
			want: [][]footer{nil, {{"Refs", "#12"}}},
		},
		{
			name: "a printed footer under a printed footer",
			in:   "feat: a thing\n\nBREAKING CHANGE: the flag is gone. In\nRelease-Note: a note",
			want: [][]footer{nil, {brk}},
		},
		{
			name: "three footers in one paragraph",
			in: "feat: a thing\n\nRelease-Note: a note\nover two lines\nRefs:\n" +
				"BREAKING CHANGE: the flag is gone. In",
			want: [][]footer{
				nil,
				{{"Release-Note", "a note\nover two lines"}},
				{{"Release-Note", "a note\nover two lines"}, {"Refs", ""}},
			},
		},
		{
			name: "a second paragraph starts again",
			in:   "feat: a thing\n\nRefs: #12\nReviewed-by: Z\n\nprose\nRelease-Note: a note\nCloses #17",
			want: [][]footer{nil, {{"Refs", "#12"}}, nil, {{"Release-Note", "a note"}}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			commit, err := convcommit.Parse(tc.in)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}

			got := make([][]footer, 0, len(tc.want))

			for _, f := range commit.Footers() {
				var above []footer
				for _, a := range f.Follows() {
					above = append(above, footer{a.Token(), a.Value()})
				}

				got = append(got, above)
			}

			if !slices.EqualFunc(got, tc.want, slices.Equal) {
				t.Errorf("Follows() = %q, want %q", got, tc.want)
			}
		})
	}
}
