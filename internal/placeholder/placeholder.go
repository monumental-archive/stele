// Package placeholder is the policy document's templated values: one
// type per vocabulary, each holding the names it admits and the filling
// of them as one definition. A policy section's field IS the type, so a
// value is decoded into it, checked by it at load and filled by it at
// use, and no other code can reach the text to fill it another way.
//
// Which vocabulary a field takes follows from what it names
// (docs/policy-schema.md): a type here is the statement of that, and
// its For takes exactly the values the vocabulary needs, so a filling
// that forgets one does not compile.
package placeholder

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The placeholders, each written once.
const (
	owner       = "{owner}"
	repo        = "{repo}"
	tag         = "{tag}"
	version     = "{version}"
	run         = "{run}"
	packageName = "{package}"
	variant     = "{variant}"
)

// placeholderRE finds a template's placeholders.
var placeholderRE = regexp.MustCompile(`\{[^{}]*\}`)

// parse finds the first placeholder text carries outside the allowed
// names, empty when there is none. Such a placeholder would be filled
// with nothing and then compared exactly, so it is refused at load and
// never discovered at use.
func parse(text string, allowed ...string) string {
	for _, ph := range placeholderRE.FindAllString(text, -1) {
		if !slices.Contains(allowed, ph) {
			return ph
		}
	}

	return ""
}

// fill replaces each placeholder with its value, verbatim, given as
// placeholder, value pairs.
func fill(text string, pairs ...string) string {
	return strings.NewReplacer(pairs...).Replace(text)
}

// template is the text every type holds. Its two methods are the ones
// no vocabulary changes.
type template struct{ text string }

// UnmarshalText takes the value as the document states it. What it may
// carry is Check's to refuse, where the field's name is known.
func (t *template) UnmarshalText(text []byte) error {
	t.text = string(text)

	return nil
}

// Templated reports whether the value carries a placeholder at all: one
// that carries none is a literal, the same for every repository.
func (t template) Templated() bool { return placeholderRE.MatchString(t.text) }

// Repository is a value a repository alone fills: {owner} and {repo}.
// The workflow identities and the source section's templates are these.
type Repository struct{ template }

// Check refuses a placeholder a repository cannot fill.
func (r Repository) Check(field string) error {
	if ph := parse(r.text, owner, repo); ph != "" {
		return fmt.Errorf("%s carries placeholder %s — it admits only %s and %s", field, ph, owner, repo)
	}

	return nil
}

// CheckKnown refuses a placeholder that no repository or release field
// takes: a typo, told apart from a release's placeholder in a field
// that has no release to fill it from, which is Check's refusal.
func (r Repository) CheckKnown(field string) error { return Release(r).Check(field) }

// For is the value for one repository.
func (r Repository) For(ownerName, repoName string) string {
	return fill(r.text, owner, ownerName, repo, repoName)
}

// Quote is the value as a refusal shows it, unfilled and quoted.
func (r Repository) Quote() string { return strconv.Quote(r.text) }

// Release is a value one release fills: {owner}, {repo}, {tag} and
// {version}. The build section's templates are these.
type Release struct{ template }

// Check refuses a placeholder a release cannot fill.
func (r Release) Check(field string) error {
	if ph := parse(r.text, owner, repo, tag, version); ph != "" {
		return fmt.Errorf("%s carries unknown placeholder %s", field, ph)
	}

	return nil
}

// For is the value for one release.
func (r Release) For(ownerName, repoName, tagName, versionNumber string) string {
	return fill(r.text, owner, ownerName, repo, repoName, tag, tagName, version, versionNumber)
}

// ReleaseDocument is the identifier of a document about one release:
// {owner}, {repo} and {version}.
type ReleaseDocument struct{ template }

// Check refuses a placeholder a release's document cannot fill.
func (d ReleaseDocument) Check(field string) error {
	return checkDocument(field, d.text, owner, repo, version)
}

// For is the identifier for one release.
func (d ReleaseDocument) For(ownerName, repoName, versionNumber string) string {
	return fill(d.text, owner, ownerName, repo, repoName, version, versionNumber)
}

// StreamDocument is the identifier of a document about one continuous
// publish, which has no version and is named by its run: {owner},
// {repo} and {run}.
type StreamDocument struct{ template }

// Check refuses a placeholder a stream publish's document cannot fill.
func (d StreamDocument) Check(field string) error {
	return checkDocument(field, d.text, owner, repo, run)
}

// For is the identifier for one run's publish.
func (d StreamDocument) For(ownerName, repoName, runID string) string {
	return fill(d.text, owner, ownerName, repo, repoName, run, runID)
}

// checkDocument is the two document identifiers' one refusal.
func checkDocument(field, text string, allowed ...string) error {
	if ph := parse(text, allowed...); ph != "" {
		return fmt.Errorf("%s carries placeholder %s — it admits only %s", field, ph, strings.Join(allowed, " "))
	}

	return nil
}

// Variant is the name of one artifact among a package's variants:
// {package} and {variant}, both of them required.
type Variant struct{ template }

// Check refuses a name missing either placeholder: two variants, or two
// packages, would then share it.
func (v Variant) Check(field string) error {
	for _, ph := range []string{packageName, variant} {
		if !strings.Contains(v.text, ph) {
			return fmt.Errorf("%s %q does not name %s — one artifact per package per variant", field, v.text, ph)
		}
	}

	return nil
}

// For is the name for one package and one variant.
func (v Variant) For(pkg, variantName string) string {
	return fill(v.text, packageName, pkg, variant, variantName)
}

// Feature is one build feature of a variant: {variant}, which it need
// not carry — a feature every variant is built with names none. It has
// no Check: any other text is the feature's own name, for the build
// tool to know.
type Feature struct{ template }

// For is the feature for one variant.
func (f Feature) For(variantName string) string { return fill(f.text, variant, variantName) }
