package convcommit_test

import (
	"errors"
	"slices"
	"strings"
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
		{"no type", "(api): add a thing", ": no type"},
		{"unclosed scope", "feat(api: add a thing", ": scope is not closed"},
		{"empty scope", "feat(): add a thing", ": scope is empty"},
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

			if got.Body() != "" {
				t.Errorf("Body() = %q, want empty for a header-only commit", got.Body())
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
// ships a major change as a minor one.
func TestBreakingIsEitherMechanism(t *testing.T) {
	for _, tc := range []struct {
		name     string
		in       string
		breaking bool
		desc     string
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
			desc:     "use features unavailable in Node 6.",
		},
		{
			name:     "hyphenated footer token",
			in:       "chore: drop support for Node 6\n\nBREAKING-CHANGE: use features unavailable in Node 6.",
			breaking: true,
			desc:     "use features unavailable in Node 6.",
		},
		{
			name:     "both mechanisms agree",
			in:       "chore!: drop support for Node 6\n\nBREAKING CHANGE: node 6 is end of life.",
			breaking: true,
			desc:     "node 6 is end of life.",
		},
		{
			name:     "the first of two breaking footers describes the break",
			in:       "chore: drop Node\n\nBREAKING CHANGE: node 6 is gone.\nBREAKING CHANGE: so is node 8.",
			breaking: true,
			desc:     "node 6 is gone.",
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

			if got.BreakingDescription() != tc.desc {
				t.Errorf("BreakingDescription() = %q, want %q", got.BreakingDescription(), tc.desc)
			}
		})
	}
}

// The spec's multi-paragraph worked example: body paragraphs are kept
// whole, and the footer section begins at the first token/separator pair.
func TestParseBodyAndFooters(t *testing.T) {
	const message = `fix: prevent racing of requests

Introduce a request id and a reference to latest request. Dismiss
incoming responses other than from latest request.

Remove timeouts which were used to mitigate the racing issue but are
obsolete now.

Reviewed-by: Z
Refs: #123`

	got, err := convcommit.Parse(message)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	wantBody := "Introduce a request id and a reference to latest request. Dismiss\n" +
		"incoming responses other than from latest request.\n\n" +
		"Remove timeouts which were used to mitigate the racing issue but are\n" +
		"obsolete now."
	if got.Body() != wantBody {
		t.Errorf("Body() = %q, want %q", got.Body(), wantBody)
	}

	want := []struct{ token, value string }{
		{"Reviewed-by", "Z"},
		{"Refs", "#123"},
	}

	footers := got.Footers()
	if len(footers) != len(want) {
		t.Fatalf("Footers() = %d footers, want %d", len(footers), len(want))
	}

	for i, w := range want {
		if footers[i].Token() != w.token || footers[i].Value() != w.value {
			t.Errorf("footer %d = %q: %q, want %q: %q",
				i, footers[i].Token(), footers[i].Value(), w.token, w.value)
		}
	}
}

// §8's second separator, and §10's rule that a footer value runs until
// the next token — across the newlines of its paragraph.
func TestFooterSeparatorsAndContinuation(t *testing.T) {
	const message = `feat: a thing

BREAKING CHANGE: the first line
and a continuation line
Closes #17
Signed-off-by: A Person <a@example.com>`

	got, err := convcommit.Parse(message)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if !got.IsBreaking() {
		t.Error("IsBreaking() = false, want true")
	}

	wantDesc := "the first line\nand a continuation line"
	if got.BreakingDescription() != wantDesc {
		t.Errorf("BreakingDescription() = %q, want %q", got.BreakingDescription(), wantDesc)
	}

	want := []struct{ token, value string }{
		{"BREAKING CHANGE", wantDesc},
		// The "#" belongs to the value: "Closes #17" refers to #17.
		{"Closes", "#17"},
		{"Signed-off-by", "A Person <a@example.com>"},
	}

	footers := got.Footers()
	if len(footers) != len(want) {
		t.Fatalf("Footers() = %d footers, want %d", len(footers), len(want))
	}

	for i, w := range want {
		if footers[i].Token() != w.token || footers[i].Value() != w.value {
			t.Errorf("footer %d = %q: %q, want %q: %q",
				i, footers[i].Token(), footers[i].Value(), w.token, w.value)
		}
	}
}

// A footer's value is one paragraph: a blank line ends it, and what
// stands after belongs to no footer until a line that is one. The rule is
// where a line stands, never what it says, so a separator a forge writes
// ahead of its own trailers and a line of prose are left out alike.
func TestFooterValueEndsAtABlankLine(t *testing.T) {
	type footer struct{ token, value string }

	const twoLines = "the first line\nand the second"

	for _, tc := range []struct {
		name     string
		in       string
		breaking string
		footers  []footer
	}{
		{
			name: "a separator and trailers after a breaking change",
			in: "feat: a thing\n\nBREAKING CHANGE: " + twoLines + "\n\n---------\n\n" +
				"Signed-off-by: A Person <a@example.com>\nCo-authored-by: B Person <b@example.com>\n",
			breaking: twoLines,
			footers: []footer{
				{"BREAKING CHANGE", twoLines},
				{"Signed-off-by", "A Person <a@example.com>"},
				{"Co-authored-by", "B Person <b@example.com>"},
			},
		},
		{
			name:    "prose after a blank line",
			in:      "fix: a thing\n\nReviewed-by: Z\n\nprose of no footer\nover two lines",
			footers: []footer{{"Reviewed-by", "Z"}},
		},
		{
			name:    "a separator after a footer that is not breaking",
			in:      "fix: a thing\n\nRefs: #12\n\n---------\n\nSigned-off-by: A Person <a@example.com>",
			footers: []footer{{"Refs", "#12"}, {"Signed-off-by", "A Person <a@example.com>"}},
		},
		{
			name:    "a line of spaces is blank",
			in:      "fix: a thing\n\nRefs: #12\n  \nprose of no footer",
			footers: []footer{{"Refs", "#12"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			commit, err := convcommit.Parse(tc.in)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}

			if got := commit.BreakingDescription(); got != tc.breaking {
				t.Errorf("BreakingDescription() = %q, want %q", got, tc.breaking)
			}

			got := make([]footer, 0, len(tc.footers))
			for _, f := range commit.Footers() {
				got = append(got, footer{f.Token(), f.Value()})
			}

			if !slices.Equal(got, tc.footers) {
				t.Errorf("Footers() = %q, want %q", got, tc.footers)
			}
		})
	}
}

// A body with no footers at all, and CRLF input: git hands back whatever
// the committer's platform wrote, and a stray \r inside a token would
// silently stop it matching.
func TestBodyWithoutFootersAndCRLF(t *testing.T) {
	got, err := convcommit.Parse("fix: a thing\r\n\r\njust a body, no trailers\r\n\r\nRefs: #9")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if got.Body() != "just a body, no trailers" {
		t.Errorf("Body() = %q", got.Body())
	}

	if len(got.Footers()) != 1 || got.Footers()[0].Value() != "#9" {
		t.Errorf("Footers() = %v, want one Refs footer with value #9", got.Footers())
	}

	bodyOnly, err := convcommit.Parse("docs: a thing\n\nplain prose with no trailer lines at all")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if len(bodyOnly.Footers()) != 0 {
		t.Errorf("Footers() = %v, want none", bodyOnly.Footers())
	}

	if !strings.HasPrefix(bodyOnly.Body(), "plain prose") {
		t.Errorf("Body() = %q", bodyOnly.Body())
	}
}
