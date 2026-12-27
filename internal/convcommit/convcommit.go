// Package convcommit parses Conventional Commits 1.0.0 messages into a
// type whose fields have already resolved the spec's awkward parts, so
// no caller has to resolve them again and reach a different answer.
//
// The defect this exists to make unwritable: a breaking change may be
// declared in TWO places — a "!" before the colon in the header (§13) or
// a "BREAKING CHANGE" footer (§12) — and a reader that checks one and
// forgets the other silently ships a major change as a minor one. Commit
// has no "!" accessor and no footer search for callers to get wrong;
// IsBreaking is computed once, from both sources, at parse.
//
// The other three the spec states and implementations drop:
//
//   - Type and scope are case-insensitive (§15). They are lowercased at
//     parse, so a downstream comparison cannot be case-sensitive.
//   - "BREAKING CHANGE" is the ONE case-sensitive unit (§15). A
//     lowercase "breaking-change:" footer is a perfectly good footer and
//     is NOT a breaking-change declaration; treating it as one lets a
//     typo mint a major version.
//   - A message that is not a conventional commit is its own outcome
//     (ErrNotConventional), never a Commit with an empty type. What to
//     do with an unconventional commit is a policy judgement, and a
//     zero-valued Commit would make it look like a decided one.
//
// Three readings are this package's own. §10 lets a footer's value contain
// "spaces and newlines" and does not say whether it crosses a blank
// line. Here a footer's value is its paragraph, the reading git's own
// trailers have: the value keeps its line breaks and ends at a blank
// line, and what follows belongs to no footer until a line that is one.
//
// §8 separates a token from its value by a colon AND a space. Here a
// colon that ends the line separates too, for every token: where the
// value starts on the next line, git's message cleanup strips the space
// that ended the token's own, and a reader that asks for it takes a
// declared break for prose.
//
// The spec does not say which characters a scope or a description may
// hold. Here each is one line of text (OneLine). Git folds the line ends
// of a subject itself and keeps every other control character; this
// package folds those too, because its values are printed on lines that
// programs read and into a changelog.
package convcommit

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// ErrNotConventional reports a message with no conventional header. It
// is a sentinel because "this commit says nothing about versioning" is a
// routine, expected answer a caller must be able to test for without
// matching on diagnostic text.
var ErrNotConventional = errors.New("convcommit: message has no conventional commit header")

// A footer token is a word using "-" in place of whitespace (§9),
// separated by ": " or " #" (§8), or by the ":" that ends its line.
// "BREAKING CHANGE" is the single exception permitted to carry a space,
// and only in that exact casing — §15 makes it the one case-sensitive
// unit in the format. The "#" of the second separator is captured
// because it belongs to the value: "Closes #17" has the value "#17", not
// "17".
var footerRE = regexp.MustCompile(`^(BREAKING CHANGE|[A-Za-z0-9-]+)(?:: | (#)|:$)`)

// The two spellings of a breaking-change footer token (§12, §16), both
// uppercase by §15.
const (
	breakingSpaced   = "BREAKING CHANGE"
	breakingHyphened = "BREAKING-CHANGE"
)

// Commit is a parsed conventional commit. Fields are unexported: a
// Commit exists only by way of Parse, so every one a caller holds has
// already satisfied the format.
type Commit struct {
	typ         string
	scope       string
	description string
	footers     []Footer
	breaking    bool
	breaks      []string
}

// Footer is one trailer: its token as written, the lines of its value's
// paragraph, and the footers that stand above it in that paragraph. The
// token's own line is the first of the lines only when it holds text.
type Footer struct {
	token   string
	lines   []string
	follows []Footer
}

// Token reports the footer's token as written.
func (f Footer) Token() string { return f.token }

// Value reports the footer's value, the lines of its paragraph joined by
// newlines. It is empty for a footer that says nothing.
func (f Footer) Value() string { return strings.Join(f.lines, "\n") }

// DeclaresBreak reports whether the footer is a breaking-change
// declaration (§12): one of the token's two spellings, in uppercase (§15).
func (f Footer) DeclaresBreak() bool {
	return f.token == breakingSpaced || f.token == breakingHyphened
}

// Follows reports the footers above this one with no blank line between,
// in the order written. This footer's token line ended the value of the
// last of them, whether its author meant a footer there or a line of
// prose was wrapped at a word and a colon. It is empty for the first
// footer of a paragraph.
func (f Footer) Follows() []Footer { return f.follows }

// Parse reads a full commit message — subject line, prose and footers.
// A message with no conventional header returns ErrNotConventional.
func Parse(message string) (Commit, error) {
	normalised := strings.ReplaceAll(message, "\r\n", "\n")
	header, rest, _ := strings.Cut(normalised, "\n")

	commit, err := parseHeader(header)
	if err != nil {
		return Commit{}, err
	}

	commit.footers = parseFooters(strings.Split(rest, "\n"))

	// §12 and §13 are alternatives, not a precedence: either declares the
	// change breaking. A footer additionally says what broke, which the
	// header form does not (§13 says the commit description serves
	// instead), and a commit may break several things.
	for _, f := range commit.footers {
		if f.DeclaresBreak() {
			commit.breaking = true
			commit.breaks = append(commit.breaks, f.Value())
		}
	}

	return commit, nil
}

// parseHeader reads "type(scope)!: description" (§1, §4, §5).
func parseHeader(header string) (Commit, error) {
	// §1 requires a terminal colon AND space; "feat:x" is not a
	// conventional header, and accepting it would invent a type from any
	// message containing a colon.
	prefix, description, ok := strings.Cut(header, ": ")
	if !ok {
		return Commit{}, ErrNotConventional
	}

	description = OneLine(description)
	if description == "" {
		return Commit{}, fmt.Errorf("%w: no description after the type", ErrNotConventional)
	}

	var breaking bool

	if strings.HasSuffix(prefix, "!") {
		breaking = true
		prefix = prefix[:len(prefix)-1]
	}

	ts, err := splitTypeScope(prefix)
	if err != nil {
		return Commit{}, err
	}

	return Commit{
		typ:         strings.ToLower(ts.typ),
		scope:       strings.ToLower(ts.scope),
		description: description,
		breaking:    breaking,
	}, nil
}

// typeScope keeps the header's two nouns together. They are the same
// kind of thing in the same order and would transpose silently as a
// positional pair — the reason semver's core is a struct too.
type typeScope struct {
	typ   string
	scope string
}

// splitTypeScope separates "type" from "type(scope)".
func splitTypeScope(prefix string) (typeScope, error) {
	ts := typeScope{typ: prefix}

	if open := strings.IndexByte(prefix, '('); open >= 0 {
		if !strings.HasSuffix(prefix, ")") {
			return typeScope{}, fmt.Errorf("%w: scope is not closed", ErrNotConventional)
		}

		ts = typeScope{typ: prefix[:open], scope: OneLine(prefix[open+1 : len(prefix)-1])}
		if ts.scope == "" {
			return typeScope{}, fmt.Errorf("%w: scope is empty", ErrNotConventional)
		}

		if strings.ContainsAny(ts.scope, "()") {
			return typeScope{}, fmt.Errorf("%w: scope contains parentheses", ErrNotConventional)
		}
	}

	if ts.typ == "" {
		return typeScope{}, fmt.Errorf("%w: no type", ErrNotConventional)
	}

	// A noun (§1). Anything with whitespace or punctuation is prose that
	// happened to contain a colon — `Revert "feat: x"` is the message
	// this refusal exists for.
	for i := range len(ts.typ) {
		b := ts.typ[i]

		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9', b == '-':
		default:
			return typeScope{}, fmt.Errorf("%w: type %q is not a bare word", ErrNotConventional, ts.typ)
		}
	}

	return ts, nil
}

// parseFooters reads each trailer and the lines that continue it, out of
// every line below the header. A value ends at the next trailer (§10) or
// at a blank line, whichever comes first; a line that is not a trailer
// and stands before the first one, or after such a blank, is prose and
// belongs to no footer.
//
// §9 requires "-" in place of whitespace in a token to tell a trailer
// from one more line of prose. A line of prose that happens to look like
// a trailer is therefore read as one — inherent to the format, not a
// choice made here. Each footer keeps those it follows in its paragraph,
// so a caller can tell where that may have happened.
func parseFooters(lines []string) []Footer {
	var (
		footers []Footer
		open    bool // the last footer's paragraph has not ended
		first   int  // the first footer of that paragraph
	)

	for _, line := range lines {
		text := line

		token := footerRE.FindStringSubmatch(line)
		if token != nil {
			if !open {
				first = len(footers)
			}

			footers = append(footers, Footer{token: token[1], follows: footers[first:]})
			text = token[2] + line[len(token[0]):]
		}

		said := strings.TrimSpace(text) != ""

		// A trailer opens its paragraph whether or not its own line says
		// anything: the text may start on the next.
		open = token != nil || open && said
		if open && said {
			last := &footers[len(footers)-1]
			last.lines = append(last.lines, text)
		}
	}

	return footers
}

// OneLine folds a value to one line of text: every run of whitespace and
// control characters is one space, and none stands at either end. A value
// of nothing else is empty.
func OneLine(value string) string {
	return strings.Join(strings.FieldsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}), " ")
}

// Type reports the commit type, lowercased (§15).
func (c *Commit) Type() string { return c.typ }

// Scope reports the commit scope, one line of text, lowercased, empty
// when absent.
func (c *Commit) Scope() string { return c.scope }

// Description reports the header's description, one line of text.
func (c *Commit) Description() string { return c.description }

// Footers reports the trailers in the order written.
func (c *Commit) Footers() []Footer { return c.footers }

// IsBreaking reports whether this commit declares a breaking change, by
// EITHER of the spec's two mechanisms — the header's "!" (§13) or a
// BREAKING CHANGE footer (§12). There is deliberately no way to ask
// about only one of them.
func (c *Commit) IsBreaking() bool { return c.breaking }

// Breaks reports what the commit says it broke: the value of every
// BREAKING CHANGE footer, in the order written and with the line breaks
// of its paragraph as the commit wrapped them. A footer that says nothing
// is an empty value among them. It is empty for a commit that declared
// its break with "!" alone, where §13 says the commit description serves
// as the description.
func (c *Commit) Breaks() []string { return c.breaks }
