// Package manifest locates and rewrites version mirrors: the files in a
// release tree that carry a copy of the version whose single source is
// the git history. A Cargo workspace
// mirrors it into `[workspace.package] version` and into the internal
// path-dependency constraints; a single crate into `[package] version`;
// a virtual workspace into no root field at all, only its members' own;
// a citation file into CITATION.cff's `version:`. At release time every
// copy must equal the derived truth.
//
// Mirrors are DERIVED STATE, and this package applies the discipline the
// org settled for derived state generally (the pgrx upgrade-script
// precedent): derived, never typed; a mirror that carries anything but
// the last release or the release being cut is evidence and is REFUSED,
// never silently repaired. A mirror already at the release being cut is
// that release's own write: a rewrite that was interrupted is finished
// by running it again. Before a first release there is no last release
// to carry, so the mirrors are held to one another (Forbidding).
//
// The mechanics follow one rule with two halves — share the definition,
// never share the derivation. The definition of "where versions live" is
// the reader (Detect), and it is deliberately shared by every leg:
// detection, the pre-write check, and the post-write
// verification all see the tree through the same parser, so the legs
// cannot disagree about what a mirror is. The derivation — the byte
// splice that rewrites a value — is verified by RE-READING its output
// through that reader, never by trusting the splicer's own bookkeeping:
// a writer checked by its own inverse passes its own exam.
//
// A whole-file scan for the old version string is deliberately NOT the
// check. An external dependency may legitimately pin a version that
// equals the released one, so "no old-version mention survives" is not a
// fact about correct rewriting — the site list is. Parse for location,
// splice the bytes, re-read the result.
package manifest

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/Masterminds/semver/v3"
)

// The manifest kinds this package knows. A closed set, deliberately:
// a new kind (package.json, a new ecosystem) is added HERE, at the type
// — its read, its sites, its refusals, its table tests — never as
// another pattern at a rewrite site.
const (
	// KindCargoWorkspace is the canonical workspace shape:
	// `[workspace.package] version` is the source and internal
	// path-dependency constraints in `[workspace.dependencies]` mirror it.
	KindCargoWorkspace = "cargo-workspace"

	// KindCargoPackage is a single crate: `[package] version`. Its
	// `[dependencies]` entries are NOT version sites even when they carry
	// `path`: a single crate's path dependencies are other projects with
	// their own versions, not members inheriting this one.
	KindCargoPackage = "cargo-package"

	// KindCargoVirtualWorkspace is a root with a `[workspace]` table and
	// neither `workspace.package.version` nor `package.version`: each
	// member states a version of its own, and the root none. Its manifest
	// holds no version site. The constraints in `[workspace.dependencies]`
	// are not sites either: each follows one member's version, not one
	// the root releases.
	KindCargoVirtualWorkspace = "cargo-virtual-workspace"

	// KindNone is a tree with no manifest: tags are the only source and
	// the release commit carries no version rewrite. A legitimate answer,
	// stated — not a fallback reached by failing to detect.
	KindNone = "none"
)

// Standing is where a tree's mirrors stand between releases, as the
// drift gate finds them. A tree that stands nowhere is drift, which is
// an error and never a Standing.
type Standing string

// The standings a tree can pass the drift gate with, each its own word:
// a reader must not take one for another.
const (
	// StandingNoMirrors is a tree with nothing to drift.
	StandingNoMirrors Standing = "no-mirrors"

	// StandingAgreement is a namespace with no release: there is no
	// released version for the mirrors to equal, so they are held only
	// to one another.
	StandingAgreement Standing = "agreement-only"

	// StandingReleased is every mirror at the version last released.
	StandingReleased Standing = "ok"

	// StandingPending is every mirror at the release the range calls
	// for, written before its tag is minted.
	StandingPending Standing = "pending"
)

// The files a detection reads, at the tree root by definition: manifests
// that govern a release live where the release is cut from.
const (
	cargoFile    = "Cargo.toml"
	citationFile = "CITATION.cff"
)

// Site is one location in one file that carries a copy of the version:
// the field it spells (for a reader of a refusal), the value it
// currently carries, and the byte range a rewrite replaces.
type Site struct {
	// Path names the file, relative to the tree root.
	Path string

	// Field names the location the way its format spells it —
	// "workspace.package.version", "workspace.dependencies.edtf-core",
	// "version" — so a refusal can point at a line a human recognises.
	Field string

	// Value is the version text the site carries now.
	Value string

	// The byte range of the value inside the file, and whether the
	// format quotes it there (TOML strings are quoted; a YAML plain
	// scalar is not).
	off, end int
	quoted   bool
}

// String spells the site the way every refusal does: where it is, and
// what it carries.
func (s Site) String() string {
	return fmt.Sprintf("%s %s = %q", s.Path, s.Field, s.Value)
}

// Set is every version mirror one tree carries, plus the citation date
// site, which rides the same rewrite but is a date, not a version.
type Set struct {
	// Kind is the detected manifest kind.
	Kind string

	// Sites are the version mirrors, in file order.
	Sites []Site

	// DateSite is CITATION.cff's date-released, when the file exists.
	// Not a version site: it never votes in the agreement check.
	DateSite *Site

	root  string
	files map[string][]byte
}

// ErrVirtualWorkspace refuses a virtual workspace to a caller that
// needs the one version of a tree's root.
var ErrVirtualWorkspace = errors.New("manifest: a virtual workspace has no root version")

// DetectRoot is Detect for a caller that reads or writes the one
// version of the tree's root. A virtual workspace has none, and is
// refused with ErrVirtualWorkspace: its set holds no Cargo site, and a
// caller that went on would take it for a tree with nothing to rewrite.
func DetectRoot(root string) (*Set, error) {
	set, err := Detect(root)
	if err != nil {
		return nil, err
	}

	if set.Kind == KindCargoVirtualWorkspace {
		return nil, ErrVirtualWorkspace
	}

	return set, nil
}

// Detect reads the tree and returns its version mirrors.
//
// Detection is total and honest: a root Cargo.toml either matches
// exactly one known shape or the refusal names what was found. There is
// no silent fall-through to "no manifest" while a manifest sits in the
// tree — that is how a mirror escapes the rewrite and drifts.
func Detect(root string) (*Set, error) {
	files := make(map[string][]byte)

	for _, name := range []string{cargoFile, citationFile} {
		data, err := readIn(root, name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}

		if err != nil {
			return nil, fmt.Errorf("manifest: %w", err)
		}

		files[name] = data
	}

	set, err := detect(files)
	if err != nil {
		return nil, err
	}

	set.root = root

	return set, nil
}

// detect is the reader proper, over bytes rather than a filesystem, so
// the post-rewrite verification reads its candidate output through
// EXACTLY this code path — the shared definition.
func detect(files map[string][]byte) (*Set, error) {
	set := &Set{Kind: KindNone, files: files}

	if data, ok := files[cargoFile]; ok {
		kind, sites, err := cargoSites(data)
		if err != nil {
			return nil, err
		}

		set.Kind = kind
		set.Sites = sites
	}

	if data, ok := files[citationFile]; ok {
		cite, err := citationSites(data)
		if err != nil {
			return nil, err
		}

		set.Sites = append(set.Sites, cite.version)
		set.DateSite = &cite.released
	}

	return set, nil
}

// Agree is the agreement check: the mirrors, if there are any, carry
// one value, or the refusal names each one. Mirrors that disagree are
// evidence that an earlier release went wrong, and this package's
// discipline is to surface that, never to pick a winner and heal.
func (s *Set) Agree() error {
	for _, site := range s.Sites {
		if site.Value != s.Sites[0].Value {
			return fmt.Errorf(
				"manifest: mirrors disagree — %s, but %s; "+
					"a disagreeing mirror is evidence of a broken earlier release, not something to repair here",
				named(s.Sites[:1]), named(outside(s.Sites, s.Sites[0].Value)),
			)
		}
	}

	return nil
}

// Version is the one version the mirrors agree on. A tree with no
// mirrors has none, and is refused.
func (s *Set) Version() (string, error) {
	if len(s.Sites) == 0 {
		return "", errors.New("manifest: no version mirrors in this tree")
	}

	if err := s.Agree(); err != nil {
		return "", err
	}

	return s.Sites[0].Value, nil
}

// Forbidding is the one judgement of a pending rewrite: the sites that
// forbid rewriting the mirrors to next, the release being cut, in site
// order. base is the version last released, nil in a namespace with no
// release.
//
// After a release, a site forbids the rewrite when it carries neither
// base nor next. Before the first, nothing has written the mirrors, so
// what they carry is a placeholder nobody released and the one thing
// they can show is that they disagree: the sites not yet at next are
// held to one another, and all of them forbid the rewrite when they do
// not carry one value. A mix of the allowed values is what an
// interrupted rewrite leaves, and rewriting to next completes it.
func (s *Set) Forbidding(base, next *semver.Version) []Site {
	if base != nil {
		return outside(s.Sites, base.String(), next.String())
	}

	unwritten := outside(s.Sites, next.String())
	if (&Set{Sites: unwritten}).Agree() != nil {
		return unwritten
	}

	return nil
}

// Pending is the pre-write check: Forbidding as an error, each site
// that forbids the rewrite refused by name.
func (s *Set) Pending(base, next *semver.Version) error {
	forbidding := s.Forbidding(base, next)
	if len(forbidding) == 0 {
		return nil
	}

	if base == nil {
		return (&Set{Sites: forbidding}).Agree()
	}

	return fmt.Errorf(
		"manifest: mirrors carry %s but the last release is %s; "+
			"a mirror that moved on its own is evidence, not something to overwrite",
		named(forbidding), base,
	)
}

// Standing is the one judgement of the drift gate a CI run holds
// between releases, so a mirror edited by hand is caught on the pull
// request that edits it, not discovered at the next release. base is
// the version last released and next the one the range calls for, each
// nil when there is none.
//
// Mirrors all at next are not drift: they carry the release being cut,
// written by the derivation that names it (the Release PR branch, and
// the merged release commit before phase 2 mints its tag; stele#115). A
// hand edit passes only by writing exactly what the machinery would
// have written, at which point it is not drift. Mirrors ahead of a
// range that releases nothing are refused: that is a bump nothing
// called for. So is a mix of base and next, which Forbidding allows: a
// rewrite can finish an interrupted one, and a gate cannot.
func (s *Set) Standing(base, next *semver.Version) (Standing, error) {
	if len(s.Sites) == 0 {
		return StandingNoMirrors, nil
	}

	if base == nil {
		if err := s.Agree(); err != nil {
			return "", err
		}

		return StandingAgreement, nil
	}

	drift := s.Check(base.String())

	switch {
	case drift == nil:
		return StandingReleased, nil
	case next != nil && s.Check(next.String()) == nil:
		return StandingPending, nil
	default:
		return "", drift
	}
}

// Check asserts every version mirror equals expect.
func (s *Set) Check(expect string) error {
	if wrong := outside(s.Sites, expect); len(wrong) > 0 {
		return fmt.Errorf("manifest: mirrors do not carry %q: %s", expect, named(wrong))
	}

	return nil
}

// Files lists the files the sites live in, in a stable order — the list
// a release commit must contain, produced by the detection rather than
// maintained beside it. The date site adds none: it is read only from a
// file that also carries a version site.
func (s *Set) Files() []string {
	seen := make(map[string]bool)

	var out []string

	for _, site := range s.Sites {
		if !seen[site.Path] {
			seen[site.Path] = true

			out = append(out, site.Path)
		}
	}

	sort.Strings(out)

	return out
}

// outside is every one of sites that carries none of versions, in site
// order: the one test of what a mirror carries, read by every judgement.
func outside(sites []Site, versions ...string) []Site {
	var out []Site

	for _, site := range sites {
		if !slices.Contains(versions, site.Value) {
			out = append(out, site)
		}
	}

	return out
}

// named spells sites as one list for a refusal.
func named(sites []Site) string {
	spelled := make([]string, 0, len(sites))
	for _, site := range sites {
		spelled = append(spelled, site.String())
	}

	return strings.Join(spelled, ", ")
}
