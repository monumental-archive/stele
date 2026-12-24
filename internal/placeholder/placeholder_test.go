package placeholder_test

import (
	"encoding"
	"slices"
	"testing"

	"github.com/monumental-archive/stele/internal/placeholder"
)

// vocabulary is what every type offers, whatever its For takes.
type vocabulary interface {
	Check(field string) error
	Templated() bool
}

// decoded states text into v, as the policy decoder does.
func decoded(t *testing.T, v encoding.TextUnmarshaler, text string) {
	t.Helper()

	if err := v.UnmarshalText([]byte(text)); err != nil {
		t.Fatalf("UnmarshalText(%q) = %v", text, err)
	}
}

// TestVocabularies holds each type to its own vocabulary: its
// placeholders are admitted and filled, one of another vocabulary is
// refused by name, and a literal comes back as it was stated.
func TestVocabularies(t *testing.T) {
	t.Parallel()

	repository := func(t *testing.T, text string) (vocabulary, string) {
		t.Helper()

		var v placeholder.Repository

		decoded(t, &v, text)

		return v, v.For("acme", "widget")
	}

	release := func(t *testing.T, text string) (vocabulary, string) {
		t.Helper()

		var v placeholder.Release

		decoded(t, &v, text)

		return v, v.For("acme", "widget", "v1.2.3", "1.2.3")
	}

	releaseDocument := func(t *testing.T, text string) (vocabulary, string) {
		t.Helper()

		var v placeholder.ReleaseDocument

		decoded(t, &v, text)

		return v, v.For("acme", "widget", "1.2.3")
	}

	streamDocument := func(t *testing.T, text string) (vocabulary, string) {
		t.Helper()

		var v placeholder.StreamDocument

		decoded(t, &v, text)

		return v, v.For("acme", "widget", "42")
	}

	variant := func(t *testing.T, text string) (vocabulary, string) {
		t.Helper()

		var v placeholder.Variant

		decoded(t, &v, text)

		return v, v.For("ext", "17")
	}

	feature := func(t *testing.T, text string) (vocabulary, string) {
		t.Helper()

		var v placeholder.Feature

		decoded(t, &v, text)

		return v, v.For("17")
	}

	registry := func(t *testing.T, text string) (vocabulary, string) {
		t.Helper()

		var v placeholder.Registry

		decoded(t, &v, text)

		return v, v.For("w-1.2.3.tgz", "@acme/w", "1.2.3", "w")
	}

	tests := []struct {
		name            string
		state           func(t *testing.T, text string) (vocabulary, string)
		template, want  string
		foreign, refuse string
	}{
		{
			name:     "a repository's",
			state:    repository,
			template: "{owner}/{repo}/.github/workflows/{repo}.yml", want: "acme/widget/.github/workflows/widget.yml",
			foreign: "{owner}/{repo}@{tag}",
			refuse:  "f carries placeholder {tag} — it admits only {owner} {repo}",
		},
		{
			name:     "a release's",
			state:    release,
			template: "pkg:github/{owner}/{repo}@{version}?tag={tag}", want: "pkg:github/acme/widget@1.2.3?tag=v1.2.3",
			foreign: "{owner}/{repo}/{run}",
			refuse:  "f carries placeholder {run} — it admits only {owner} {repo} {tag} {version}",
		},
		{
			name:     "a release document's",
			state:    releaseDocument,
			template: "x/{owner}-{repo}-v{version}", want: "x/acme-widget-v1.2.3",
			foreign: "x/{owner}-{run}-{tag}",
			refuse:  "f carries placeholder {run} — it admits only {owner} {repo} {version}",
		},
		{
			name:     "a stream document's",
			state:    streamDocument,
			template: "x/{owner}-{repo}-run-{run}", want: "x/acme-widget-run-42",
			foreign: "x/{owner}-{version}",
			refuse:  "f carries placeholder {version} — it admits only {owner} {repo} {run}",
		},
		{
			name:     "a registry's",
			state:    registry,
			template: "https://x/{name}/{version}/{basename}/{file}", want: "https://x/@acme/w/1.2.3/w/w-1.2.3.tgz",
			foreign: "https://x/{file}/{owner}",
			refuse:  "f carries placeholder {owner} — it admits only {file} {name} {version} {basename}",
		},
		{
			// It lacks {variant} too: the stranger is refused first.
			name:     "a variant's",
			state:    variant,
			template: "{package}-pg{variant}", want: "ext-pg17",
			foreign: "{package}-{run}",
			refuse:  "f carries placeholder {run} — it admits only {package} {variant}",
		},
		{
			name:     "a feature's",
			state:    feature,
			template: "pg{variant}", want: "pg17",
			foreign: "{package}-pg{variant}",
			refuse:  "f carries placeholder {package} — it admits only {variant}",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			v, got := tt.state(t, tt.template)
			if err := v.Check("f"); err != nil {
				t.Errorf("Check(%q) = %v, want its own vocabulary admitted", tt.template, err)
			}

			if got != tt.want || !v.Templated() {
				t.Errorf("For(%q) = %q, Templated %t; want %q, true", tt.template, got, v.Templated(), tt.want)
			}

			foreign, _ := tt.state(t, tt.foreign)
			if err := foreign.Check("f"); err == nil || err.Error() != tt.refuse {
				t.Errorf("Check(%q) = %v, want %q", tt.foreign, err, tt.refuse)
			}

			// Braces that enclose no name are text like any other.
			for _, literal := range []string{"", "plain", "one{brace", "}{"} {
				v, got := tt.state(t, literal)
				if got != literal || v.Templated() {
					t.Errorf("For(%q) = %q, Templated %t; want it unchanged, false", literal, got, v.Templated())
				}
			}
		})
	}
}

// TestRepositoryCheckKnown: a typo is told apart from a release's
// placeholder, which is a known one in a field that cannot fill it.
func TestRepositoryCheckKnown(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]string{
		"{owner}/{repo}@{tag}-{version}": "",
		"{tag}/{ref}":                    "f carries placeholder {ref} — it admits only {owner} {repo} {tag} {version}",
	} {
		var v placeholder.Repository

		decoded(t, &v, text)

		got := ""
		if err := v.CheckKnown("f"); err != nil {
			got = err.Error()
		}

		if got != want {
			t.Errorf("CheckKnown(%q) = %q, want %q", text, got, want)
		}
	}
}

// TestRepositoryQuote: a refusal shows the template unfilled, quoted as
// every other refused value is.
func TestRepositoryQuote(t *testing.T) {
	t.Parallel()

	var v placeholder.Repository

	decoded(t, &v, `{owner}/"x"`)

	if got, want := v.Quote(), `"{owner}/\"x\""`; got != want {
		t.Errorf("Quote = %s, want %s", got, want)
	}
}

// TestVariantRequires: a name must carry both of its placeholders, and
// the one it lacks is named.
func TestVariantRequires(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]string{
		"{package}":     `f "{package}" does not name {variant} — one artifact per package per variant`,
		"ext-{variant}": `f "ext-{variant}" does not name {package} — one artifact per package per variant`,
	} {
		var v placeholder.Variant

		decoded(t, &v, text)

		if err := v.Check("f"); err == nil || err.Error() != want {
			t.Errorf("Check(%q) = %v, want %q", text, err, want)
		}
	}
}

// TestFeature: only the variant is filled, any other text is the
// feature's own name, and any other placeholder is refused.
func TestFeature(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]struct{ filled, refusal string }{
		"pg{variant}": {filled: "pg17"},
		"std":         {filled: "std"},
		"{package}-{variant}": {
			filled:  "{package}-17",
			refusal: "f carries placeholder {package} — it admits only {variant}",
		},
	} {
		var f placeholder.Feature

		decoded(t, &f, text)

		if got := f.For("17"); got != want.filled {
			t.Errorf("For(%q) = %q, want %q", text, got, want.filled)
		}

		refusal := ""
		if err := f.Check("f"); err != nil {
			refusal = err.Error()
		}

		if refusal != want.refusal {
			t.Errorf("Check(%q) = %q, want %q", text, refusal, want.refusal)
		}
	}
}

// TestRegistryPlaceholders: listed as the template carries them, in its
// order, a repeat and a stranger included.
func TestRegistryPlaceholders(t *testing.T) {
	t.Parallel()

	for text, want := range map[string][]string{
		"https://x/{version}/{owner}/{file}/{version}": {"{version}", "{owner}", "{file}", "{version}"},
		"https://x/one": nil,
	} {
		var r placeholder.Registry

		decoded(t, &r, text)

		if got := r.Placeholders(); !slices.Equal(got, want) {
			t.Errorf("Placeholders(%q) = %q, want %q", text, got, want)
		}
	}
}
