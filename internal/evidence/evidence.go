// Package evidence holds the release evidence manifest: the ONE
// definition of the document `stele emit manifest` writes and the
// assert contract reader decodes (docs/policy-schema.md).
//
// It exists because the two legs must agree on what the manifest IS —
// field names, required-ness, the semver rule on machineryVersion —
// and two definitions of that drift into a writer whose output the
// reader refuses (the .github#434 law: share the definition, never
// share the derivation). What each leg DOES with the document stays
// its own: the writer renders declared facts, the reader holds the
// release to what the policy asks of them, and neither can see the
// other's half.
//
// Every field is required from the first byte (stele#114).
//
// The manifest also TYPES what the release published (stele#156),
// says which class BUILT each artifact (stele#185) and which TARGET
// produced it (stele#223). Three legs needed to know which released
// assets are build subjects — the level walk, the reproducibility
// walk, the publish machinery's own resume guard — and each derived
// its own answer, so agreement was maintained by memory. Every one of
// those facts is stamped once, here, at the only moment the publisher
// holds them natively; downstream walks READ them. Deriving them
// again at every walk is the defect, not the mechanism.
package evidence

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"

	"github.com/Masterminds/semver/v3"

	"github.com/monumental-archive/stele/internal/jsonx"
)

// Schema is the manifest's own format number (docs/versioning.md):
// manifests are published release assets, immutable once shipped, and
// read later by another stele. It moved to 2 when entries gained their
// type (stele#156), to 3 when they gained the class that built them
// (stele#185), to 4 when they gained the target that produced them
// (stele#223), and to 5 when a release could name what it published to
// a registry (stele#329).
//
// It is the one shape this build reads (stele#677). A release whose
// manifest carries another number is refused by that number, and one
// published before the shape moved is before its repository's declared
// start: the policy's releasesFrom, read in internal/assert.
const Schema = 5

// The entry types — what a released asset IS. The two carry opposite
// obligations, which is the whole reason the distinction is worth a
// field: a build artifact must rebuild bit-for-bit, while a signature
// bundle CANNOT, because a Sigstore signature embeds a fresh
// timestamp and certificate on every signing. That non-reproducibility
// is a security property, and a walk that could not tell the two apart
// reported it as a defect.
//
// A third type says WHERE, not what (stele#329). A container image or
// a registry package is an artifact of the build exactly as a tarball
// is, and it is not an asset: it has no file beside the manifest, so
// no checksum manifest can pin it and a walk that read "what shipped"
// from the assets alone never saw it. An image-only release then named
// no subject at all, and a mixed one had its registry half skipped in
// silence. It is its own type rather than a build subject with a flag
// because every walk over build subjects compares them against the
// release's ASSETS, and an entry with no asset landing in that
// population is the failure the typing exists to prevent.
//
// The vocabulary is deliberately closed: an entry that is none of the
// three is a manifest this reader refuses, because unknown defaulting
// into any population is the failure this typing exists to prevent.
const (
	// TypeBuildSubject: an artifact OF the build, published as an
	// asset of the release.
	TypeBuildSubject = "build-subject"
	// TypeEvidence: a document ABOUT the release — an attestation
	// bundle, an inventory, a triage decision, a digest manifest.
	TypeEvidence = "evidence"
	// TypeRegistrySubject: an artifact OF the build, published
	// somewhere other than the release's assets.
	TypeRegistrySubject = "registry-subject"
)

// sha256RE is this format's digest spelling: lowercase hex, 64 of it.
// An entry whose digest is not one pins nothing.
var sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Manifest is the release evidence manifest. Pointer fields, because
// the reader must tell absent from zero: a manifest missing storeVsa
// is malformed, not a store-layout release.
//
// It declares FACTS — the classes shipped, the verdict layout, the
// machinery version that published the release, what it published,
// what each asset is, which class and target built it, and what it
// published somewhere other than its own assets — never
// obligations; those are the policy's.
type Manifest struct {
	Schema           *int     `json:"schema"`
	Classes          []string `json:"classes"`
	StoreVSA         *bool    `json:"storeVsa"`
	MachineryVersion *string  `json:"machineryVersion"`
	Entries          []Entry  `json:"entries,omitempty"`
}

// Entry is one thing the release published, pinned, typed, and — for
// an artifact — attributed to the class and target that built it.
// For an asset the name is the asset's; for a registry subject it is
// the name its provenance attests, which is how a verifier asks for
// it.
// Pointer fields for the manifest's own reason: an entry whose type
// is ABSENT is malformed, and absent must never decode into one of
// the two populations.
//
// A manifest cannot pin itself — a document carrying its own digest
// is not a document — so the entries are the assets published BESIDE
// it. Nothing is lost: the manifest is an evidence document, and so
// is the checksum manifest that pins it.
type Entry struct {
	Name   *string `json:"name"`
	SHA256 *string `json:"sha256"`
	Type   *string `json:"type"`
	// Class names the evidence class whose build leg produced this
	// artifact — required on a build subject, and absent on an
	// evidence document, which is about the RELEASE and belongs to no
	// single class. It scopes a per-class reproducibility rebuild: a
	// walk that rebuilt one class and judged the whole release
	// reported every other class as missing from its own rebuild
	// (measured on release-lab v0.25.3, stele#185).
	Class *string `json:"class,omitempty"`
	// Target names what that leg built — the value the publisher's
	// matrix varied to produce this artifact rather than its
	// siblings. Required and absent on exactly the entries the class
	// is, and for the same reason: a document ABOUT the release was
	// produced by no leg.
	//
	// It scopes a rebuild one grain finer than the class does,
	// because a rebuild's unit is a TARGET. A walk that judged every
	// target of the class it rebuilt reported the artifacts nobody
	// asked it to rebuild as missing from it — three of four on a
	// healthy one-target rebuild, measured on release-lab v0.26.0
	// (stele#223). The string is never interpreted here; it is joined
	// by name to what a caller declared under test, so the target
	// vocabulary stays the publisher's own.
	Target *string `json:"target,omitempty"`
}

// NewSubject builds one build-subject entry — an artifact OF the
// build, which always names the class whose leg produced it and the
// target that leg built. Two constructors rather than one with
// nullable attribution: an entry the reader must refuse is then
// unrepresentable on the writing side, which is stronger than a
// writer that can build one and a validate that catches it.
func NewSubject(name, sha256, class, target string) Entry {
	t := TypeBuildSubject

	return Entry{Name: &name, SHA256: &sha256, Type: &t, Class: &class, Target: &target}
}

// NewRegistrySubject builds one registry-subject entry — an artifact
// OF the build that the release published somewhere other than its
// assets. It names a class and a target for the reason a build subject
// does: the same leg built it.
func NewRegistrySubject(name, sha256, class, target string) Entry {
	t := TypeRegistrySubject

	return Entry{Name: &name, SHA256: &sha256, Type: &t, Class: &class, Target: &target}
}

// NewEvidence builds one evidence entry — a document ABOUT the
// release, which names no class and no target. Which classes a
// document covers is the release's declared set, and a per-entry
// answer here would be a second vocabulary for a question nothing
// asks; no build leg produced it, so no target did either.
func NewEvidence(name, sha256 string) Entry {
	t := TypeEvidence

	return Entry{Name: &name, SHA256: &sha256, Type: &t}
}

// Asset is one entry read back as values — the shape a walk consumes
// once Validate has proven every field present.
type Asset struct {
	Name   string
	SHA256 string
	Target string
}

// New builds a valid manifest or refuses — the only constructor, so
// an invalid manifest exists nowhere on the writing side.
func New(classes []string, storeVSA bool, machineryVersion string, entries []Entry) (*Manifest, error) {
	schema := Schema
	m := &Manifest{
		Schema:           &schema,
		Classes:          classes,
		StoreVSA:         &storeVSA,
		MachineryVersion: &machineryVersion,
		Entries:          entries,
	}

	if err := m.Validate(); err != nil {
		return nil, err
	}

	return m, nil
}

// Subjects lists the entries typed as build subjects, in the order
// the manifest carries them — the population a reproducibility walk
// judges. READ from the manifest's own typing: a walk that re-derived
// it here would be the second answer this field exists to retire.
func (m *Manifest) Subjects() []Asset {
	return m.subjects(nil)
}

// RegistrySubjects lists the artifacts the release published
// somewhere other than its assets, in the order the manifest carries
// them.
func (m *Manifest) RegistrySubjects() []Asset {
	return m.typed(TypeRegistrySubject, nil)
}

// SubjectsOf narrows Subjects to the artifacts ONE class built — the
// population a per-class rebuild is judged against.
func (m *Manifest) SubjectsOf(class string) []Asset {
	return m.subjects(&class)
}

// ArtifactClasses maps each artifact's name — an asset's or a registry
// subject's — to the class that built it.
//
// The key is the NAME. Validate has proven an asset's name unique, and
// that registry subjects sharing one — a repository published at
// several digests — share their class, so the map has one answer per
// name; digests are not unique by construction, because two
// identically built artifacts share one.
func (m *Manifest) ArtifactClasses() map[string]string {
	out := make(map[string]string, len(m.Entries))

	for i := range m.Entries {
		if e := &m.Entries[i]; *e.Type != TypeEvidence {
			out[*e.Name] = *e.Class
		}
	}

	return out
}

// Pins maps every ASSET entry's name to the bytes it pins — the
// manifest's whole half of the release's asset pinning, documents
// included and registry subjects not, because a registry subject is
// not an asset and no checksum manifest can name it, so a cross-check
// against the release's checksum manifest asks about everything both
// documents name (stele#219).
//
// The key is the asset NAME for the same reason ArtifactClasses uses
// it: Validate has proven names unique across entries, while digests
// are not unique by construction, because two identically built
// artifacts share one. Keying by digest would collide exactly those
// two artifacts into one answer, which is the failure this
// cross-check exists to detect rather than commit.
func (m *Manifest) Pins() map[string]string {
	out := make(map[string]string, len(m.Entries))

	for i := range m.Entries {
		//mutants:equivalent conditional_binary 26 != < every other type sorts before it
		if e := &m.Entries[i]; *e.Type != TypeRegistrySubject {
			out[*e.Name] = *e.SHA256
		}
	}

	return out
}

// Declares reports whether the release named this class among the
// ones it shipped — asked before a class-scoped walk narrows to it,
// so a class the release never shipped refuses instead of sealing an
// honest-looking verdict over a population of zero.
func (m *Manifest) Declares(class string) bool {
	return slices.Contains(m.Classes, class)
}

// Validate holds the shared shape rules. Both legs call it: the
// writer before rendering, the reader after decoding, so what leaves
// one is what the other admits — by construction, not by review.
func (m *Manifest) Validate() error {
	//mutants:equivalent conditional_binary 55 == <= a length is never negative
	if m.StoreVSA == nil || m.MachineryVersion == nil || len(m.Classes) == 0 {
		return errors.New("evidence: classes, storeVsa and machineryVersion are all required")
	}

	if !*m.StoreVSA {
		return errors.New("evidence: storeVsa is false — a release's verdicts are read from the attestation" +
			" store, and one that publishes them as assets is not a shape this build reads")
	}

	seen := make(map[string]bool, len(m.Classes))

	for i, class := range m.Classes {
		if class == "" {
			return fmt.Errorf("evidence: classes[%d] is empty — a class with no name declares nothing", i)
		}

		if seen[class] {
			return fmt.Errorf("evidence: class %q is declared twice — what a release ships is a set", class)
		}

		seen[class] = true
	}

	if _, err := semver.NewVersion(*m.MachineryVersion); err != nil {
		return fmt.Errorf("evidence: machineryVersion %q: %w", *m.MachineryVersion, err)
	}

	return m.validateEntries(seen)
}

// Parse decodes and validates one manifest — the reader's entry, and
// the writer's own post-render check: what the writer verifies is the
// rendered bytes read back through this same seam, never its own
// bookkeeping. A manifest in another schema is refused by its number,
// before a field this build does not know can refuse it first.
func Parse(raw []byte) (*Manifest, error) {
	m, err := jsonx.DecodeVersioned[Manifest](raw, Schema)
	if err != nil {
		return nil, fmt.Errorf("evidence: %w", err)
	}

	if err := m.Validate(); err != nil {
		return nil, err
	}

	return m, nil
}

// Encode writes the manifest as one JSON value plus newline.
func (m *Manifest) Encode(w io.Writer) error {
	if err := jsonx.Encode(w, m); err != nil {
		return fmt.Errorf("evidence: %w", err)
	}

	return nil
}

// subjects is the one build-subject filter; class nil takes every
// class. One walk, so the whole-release and per-class populations
// cannot disagree about what a build subject is.
func (m *Manifest) subjects(class *string) []Asset {
	return m.typed(TypeBuildSubject, class)
}

// typed is the one filter over artifacts: every entry of one artifact
// type, narrowed to a class where one is given.
func (m *Manifest) typed(entryType string, class *string) []Asset {
	var out []Asset

	for i := range m.Entries {
		e := &m.Entries[i]
		if *e.Type != entryType || class != nil && *e.Class != *class {
			continue
		}

		out = append(out, Asset{Name: *e.Name, SHA256: *e.SHA256, Target: *e.Target})
	}

	return out
}

// validateEntries holds the typing rules. Every entry names an asset,
// pins its bytes and says what it is, and an artifact says which
// declared class built it and which target it was built for; a manifest
// carrying an entry that fails any of those is refused whole, because
// the failure mode this typing exists to prevent is precisely an asset
// landing in a population it does not belong to.
func (m *Manifest) validateEntries(declared map[string]bool) error {
	if len(m.Entries) == 0 {
		return errors.New("evidence: entries is required — a manifest that lists nothing says nothing about" +
			" what the release published")
	}

	seen := newEntrySet(len(m.Entries))

	for i := range m.Entries {
		e := &m.Entries[i]

		if err := m.validateEntry(i, e, declared); err != nil {
			return err
		}

		if err := seen.add(e); err != nil {
			return err
		}
	}

	return nil
}

// entrySet holds what "the same thing twice" means, which differs by
// where the thing lives. An asset is its name: a release has one file
// of a given name. A registry subject is its name AND its digest: one
// repository published at several digests — one image per runtime
// major — is several artifacts under one attested name, and refusing
// that would refuse a release for a shape a registry has by design.
type entrySet struct {
	assets   map[string]bool
	registry map[string]bool
	// classOf is the class each registry name was built by: the
	// attribution is read back by name, so one name must have one
	// answer.
	classOf map[string]string
}

func newEntrySet(n int) *entrySet {
	return &entrySet{
		assets:   make(map[string]bool, n),
		registry: map[string]bool{},
		classOf:  map[string]string{},
	}
}

// add admits one validated entry or says which rule it broke.
func (s *entrySet) add(e *Entry) error {
	if *e.Type != TypeRegistrySubject {
		if s.assets[*e.Name] {
			return fmt.Errorf("evidence: entry %q appears twice — what a release published is a set", *e.Name)
		}

		if _, taken := s.classOf[*e.Name]; taken {
			return fmt.Errorf("evidence: %q is both an asset and a %s — one name, two places", *e.Name, TypeRegistrySubject)
		}

		s.assets[*e.Name] = true

		return nil
	}

	key := *e.SHA256 + "  " + *e.Name

	switch class, named := s.classOf[*e.Name]; {
	case s.assets[*e.Name]:
		return fmt.Errorf("evidence: %q is both an asset and a %s — one name, two places", *e.Name, TypeRegistrySubject)
	case s.registry[key]:
		return fmt.Errorf("evidence: %s %q appears twice at %s — what a release published is a set",
			TypeRegistrySubject, *e.Name, *e.SHA256)
	case named && class != *e.Class:
		return fmt.Errorf("evidence: %s %q is attributed to both %q and %q — the class is read back by name,"+
			" and one name has one answer", TypeRegistrySubject, *e.Name, class, *e.Class)
	}

	s.registry[key] = true
	s.classOf[*e.Name] = *e.Class

	return nil
}

// validateEntry holds one entry's rules, split out because the guard
// count is the point: each branch is a distinct way an asset lands in
// a population it does not belong to.
func (m *Manifest) validateEntry(i int, e *Entry, declared map[string]bool) error {
	switch {
	case e.Name == nil || *e.Name == "":
		return fmt.Errorf("evidence: entries[%d] has no name — an entry naming no asset types nothing", i)
	case e.SHA256 == nil:
		return fmt.Errorf("evidence: entries[%d] (%s) has no sha256 — an entry that pins no bytes"+
			" pins nothing", i, *e.Name)
	case !sha256RE.MatchString(*e.SHA256):
		return fmt.Errorf("evidence: entries[%d] (%s): sha256 %q is not a sha256 digest",
			i, *e.Name, *e.SHA256)
	case e.Type == nil:
		return fmt.Errorf("evidence: entries[%d] (%s) has no type — an unclassified asset must never"+
			" default into either population", i, *e.Name)
	case *e.Type != TypeBuildSubject && *e.Type != TypeEvidence && *e.Type != TypeRegistrySubject:
		return fmt.Errorf("evidence: entries[%d] (%s): type %q is none of %q, %q and %q — the vocabulary is"+
			" closed on purpose", i, *e.Name, *e.Type, TypeBuildSubject, TypeEvidence, TypeRegistrySubject)
	}

	if err := m.validateEntryClass(i, e, declared); err != nil {
		return err
	}

	return validateEntryTarget(i, e)
}

// validateEntryClass holds the class rules. A class is owed by an
// artifact and refused on a document: what a document is about is the
// release, and attributing one to a single class would be a second
// vocabulary. The name must be one the manifest already declared —
// an entry claiming a class the release did not ship is incoherent
// about its own document, and the check needs no policy to make it.
func (m *Manifest) validateEntryClass(i int, e *Entry, declared map[string]bool) error {
	if *e.Type == TypeEvidence {
		if e.Class != nil {
			return fmt.Errorf("evidence: entries[%d] (%s) is %s and carries class %q — a document ABOUT the"+
				" release belongs to no one class", i, *e.Name, TypeEvidence, *e.Class)
		}

		return nil
	}

	switch {
	case e.Class == nil || *e.Class == "":
		return fmt.Errorf("evidence: entries[%d] (%s) has no class — an artifact no class claims cannot be"+
			" scoped by a per-class rebuild, and would go unjudged in silence", i, *e.Name)
	case !declared[*e.Class]:
		return fmt.Errorf("evidence: entries[%d] (%s): class %q is not one this release declared (%v)"+
			" — an artifact built by a class the release does not ship places nothing",
			i, *e.Name, *e.Class, m.Classes)
	}

	return nil
}

// validateEntryTarget holds the target rules: the class rules one
// grain finer, deliberately the same shape — owed by an artifact and
// refused on a document.
//
// There is no declared list to check the name against, and inventing
// one would be this tool holding an opinion about the publisher's
// build matrix. What a target IS belongs to the caller; that one is
// STATED belongs to the manifest, because an artifact whose target
// nobody wrote down falls out of every target-scoped rebuild in
// silence — the same defect as an unattributed artifact one field
// over.
func validateEntryTarget(i int, e *Entry) error {
	if *e.Type == TypeEvidence {
		if e.Target != nil {
			return fmt.Errorf("evidence: entries[%d] (%s) is %s and carries target %q — a document ABOUT the"+
				" release was produced by no build leg", i, *e.Name, TypeEvidence, *e.Target)
		}

		return nil
	}

	if e.Target == nil || *e.Target == "" {
		return fmt.Errorf("evidence: entries[%d] (%s) has no target — an artifact no target claims cannot be"+
			" scoped by a rebuild that covers one, and would go unjudged in silence", i, *e.Name)
	}

	return nil
}
