// Fuzz target for the conventional-commit parser (#38, named as a
// fuzz surface when #6 closed into #38): commit messages are
// human-typed bytes with no schema at all, and the version derivation
// walks every one of them. Seeds are real messages from this
// repository's own history.

package convcommit_test

import (
	"errors"
	"regexp"
	"testing"

	"github.com/monumental-archive/stele/internal/convcommit"
)

// breakingLineRE finds a line below the header that starts with a
// breaking token and its separator, or the token and colon git leaves
// where the separator ended the line. The header is not one of them:
// "BREAKING-CHANGE: x" on the first line is a commit type (§1).
var breakingLineRE = regexp.MustCompile(`\nBREAKING[ -]CHANGE:(?: |\r?\n|$)`)

// oneLineRE is one line of text, or none: no whitespace and no control
// character but single spaces, each between two others.
var oneLineRE = regexp.MustCompile(`^(?:[^\pZ\p{Cc}]+(?: [^\pZ\p{Cc}]+)*)?$`)

func FuzzParse(f *testing.F) {
	f.Add("feat(assert): re-verify the corpus with --depth full (#78)\n\nBody text.\n\nCloses #4.")
	f.Add("fix(assert): retry transport, split classes, narrow the burn (#70)")
	f.Add("chore: release v0.5.0 (#72)")
	f.Add("feat!: breaking\n\nBREAKING CHANGE: the flag is gone")
	f.Add("feat: replace the flag\n\nBREAKING CHANGE: \nthe old flag is gone\n")
	f.Add("feat: replace the flag\n\nBREAKING CHANGE:\nthe old flag is gone\n")
	f.Add("feat: replace the flag\n\nBREAKING-CHANGE:\n  the old flag is gone\n")
	f.Add("feat!: replace the flag\n\nBREAKING CHANGE: the old flag is gone.\n" +
		"BREAKING CHANGE: the config key is renamed.\n")
	f.Add("feat: replace the flag\n\nBREAKING CHANGE: a break.\nRelease-Note:\n  a note\n")
	f.Add("feat: a thing\n\nBREAKING CHANGE: a break. In\nedtf-calendars: more.\nCloses #17\n\nRefs: #12\nReviewed-by: Z")
	f.Add("BREAKING-CHANGE: a type, not a footer")
	f.Add("revert: \"feat(x): y\"")
	f.Add("feat(x\rbreaking=true): y")
	f.Add("feat(\x1b[31mx): one\x1cthing\u2028## [9.9.9] - forged")
	f.Add("feat(\u00a0): \x00")
	f.Add("not a conventional message at all")
	f.Add("")

	f.Fuzz(func(t *testing.T, message string) {
		commit, err := convcommit.Parse(message)
		if err != nil {
			// A refusal is an answer, and there is one kind of it.
			if !errors.Is(err, convcommit.ErrNotConventional) {
				t.Errorf("Parse(%q) error = %v, want it to wrap ErrNotConventional", message, err)
			}

			return
		}

		for _, value := range []string{commit.Scope(), commit.Description()} {
			if !oneLineRE.MatchString(value) {
				t.Errorf("Parse(%q) holds %q, want one line of text", message, value)
			}
		}

		if breakingLineRE.MatchString(message) && !commit.IsBreaking() {
			t.Errorf("Parse(%q) declares a break and IsBreaking() = false", message)
		}

		// A footer starts its paragraph or stands one below the footer
		// before it, whose own it then shares.
		above := 0

		for i, footer := range commit.Footers() {
			got := len(footer.Follows())
			if got != 0 && (i == 0 || got != above+1) {
				t.Errorf("Parse(%q): footer %d follows %d, want none or %d", message, i, got, above+1)
			}

			above = got
		}
	})
}
