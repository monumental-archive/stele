// Package placeholder is the policy document's templated values: one
// type per vocabulary, each holding the names it admits and the filling
// of them as one definition. A policy section's field IS the type, so a
// value is decoded into it, checked by it at load and filled by it at
// use, and no other code can reach the text to fill it another way.
//
// Which vocabulary a field takes follows from what it names
// (docs/policy-schema.md): a type here is the statement of that. Its
// names method is the one list of its placeholders: Check admits them,
// and For fills them, taking one value per name in the list's order, so
// a filling that forgets one does not compile.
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

// The registry address's placeholders. They are exported because
// Placeholders hands them out: where each one's value comes from, and
// how it is escaped, is the registry's rule and not the vocabulary's.
const (
	File     = "{file}"
	Name     = "{name}"
	Version  = version
	Basename = "{basename}"
)

// placeholderRE finds a template's placeholders.
var placeholderRE = regexp.MustCompile(`\{[^{}]*\}`)

// carried lists the placeholders text carries, in the order it carries
// them.
//
//mutants:equivalent boundary_value regexp returns every match for any negative n, so -2 reads as -1 does
func carried(text string) []string { return placeholderRE.FindAllString(text, -1) }

// admit refuses the first placeholder text carries outside names. Such
// a placeholder would be filled with nothing and then compared exactly,
// so it is refused at load and never discovered at use.
func admit(field, text string, names []string) error {
	for _, ph := range carried(text) {
		if !slices.Contains(names, ph) {
			return fmt.Errorf("%s carries placeholder %s — it admits only %s", field, ph, strings.Join(names, " "))
		}
	}

	return nil
}

// fill replaces each of names with the value at its place, verbatim.
func fill(text string, names []string, values ...string) string {
	var pairs []string
	for i, value := range values {
		pairs = append(pairs, names[i], value)
	}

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
func (r Repository) Check(field string) error { return admit(field, r.text, r.names()) }

// CheckKnown refuses a placeholder that no repository or release field
// takes: a typo, told apart from a release's placeholder in a field
// that has no release to fill it from, which is Check's refusal.
func (r Repository) CheckKnown(field string) error {
	return admit(field, r.text, Release(r).names())
}

// For is the value for one repository.
func (r Repository) For(ownerName, repoName string) string {
	return fill(r.text, r.names(), ownerName, repoName)
}

// Quote is the value as a refusal shows it, unfilled and quoted.
func (r Repository) Quote() string { return strconv.Quote(r.text) }

func (Repository) names() []string { return []string{owner, repo} }

// Release is a value one release fills: {owner}, {repo}, {tag} and
// {version}. The build section's templates are these.
type Release struct{ template }

// Check refuses a placeholder a release cannot fill.
func (r Release) Check(field string) error { return admit(field, r.text, r.names()) }

// For is the value for one release.
func (r Release) For(ownerName, repoName, tagName, versionNumber string) string {
	return fill(r.text, r.names(), ownerName, repoName, tagName, versionNumber)
}

func (Release) names() []string { return []string{owner, repo, tag, version} }

// ReleaseDocument is the identifier of a document about one release:
// {owner}, {repo} and {version}.
type ReleaseDocument struct{ template }

// Check refuses a placeholder a release's document cannot fill.
func (d ReleaseDocument) Check(field string) error { return admit(field, d.text, d.names()) }

// For is the identifier for one release.
func (d ReleaseDocument) For(ownerName, repoName, versionNumber string) string {
	return fill(d.text, d.names(), ownerName, repoName, versionNumber)
}

func (ReleaseDocument) names() []string { return []string{owner, repo, version} }

// StreamDocument is the identifier of a document about one continuous
// publish, which has no version and is named by its run: {owner},
// {repo} and {run}.
type StreamDocument struct{ template }

// Check refuses a placeholder a stream publish's document cannot fill.
func (d StreamDocument) Check(field string) error { return admit(field, d.text, d.names()) }

// For is the identifier for one run's publish.
func (d StreamDocument) For(ownerName, repoName, runID string) string {
	return fill(d.text, d.names(), ownerName, repoName, runID)
}

func (StreamDocument) names() []string { return []string{owner, repo, run} }

// Variant is the name of one artifact among a package's variants:
// {package} and {variant}, both of them required.
type Variant struct{ template }

// Check refuses a placeholder a variant cannot fill, then a name
// missing either of its own: two variants, or two packages, would then
// share it.
func (v Variant) Check(field string) error {
	if err := admit(field, v.text, v.names()); err != nil {
		return err
	}

	for _, ph := range v.names() {
		if !strings.Contains(v.text, ph) {
			return fmt.Errorf("%s %q does not name %s — one artifact per package per variant", field, v.text, ph)
		}
	}

	return nil
}

// For is the name for one package and one variant.
func (v Variant) For(pkg, variantName string) string {
	return fill(v.text, v.names(), pkg, variantName)
}

func (Variant) names() []string { return []string{packageName, variant} }

// Feature is one build feature of a variant: {variant}, which it need
// not carry — a feature every variant is built with names none. The
// text around it is the feature's own name, for the build tool to know.
type Feature struct{ template }

// Check refuses a placeholder a variant's feature cannot fill.
func (f Feature) Check(field string) error { return admit(field, f.text, f.names()) }

// For is the feature for one variant.
func (f Feature) For(variantName string) string { return fill(f.text, f.names(), variantName) }

func (Feature) names() []string { return []string{variant} }

// Registry is the address one published file is served at: {file},
// {name}, {version} and {basename}.
type Registry struct{ template }

// Check refuses a placeholder a published file cannot fill.
func (r Registry) Check(field string) error { return admit(field, r.text, r.names()) }

// Placeholders lists what the address carries, in the order it carries
// them, so a caller with more than one fault to report names the first.
func (r Registry) Placeholders() []string { return carried(r.text) }

// For is the address of one file. The values are taken as they are to
// stand in it: escaping them is the caller's.
func (r Registry) For(file, name, versionNumber, basename string) string {
	return fill(r.text, r.names(), file, name, versionNumber, basename)
}

func (Registry) names() []string { return []string{File, Name, Version, Basename} }
