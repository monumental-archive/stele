// The one manifest definition, held from both sides: what the writer
// renders the reader admits (the round trip), and every malformed
// shape refuses by name — an asset the typing cannot place must never
// land in a population by default.

package evidence_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/evidence"
)

const (
	digestA = "1111111111111111111111111111111111111111111111111111111111111111"
	digestB = "2222222222222222222222222222222222222222222222222222222222222222"
	digestC = "3333333333333333333333333333333333333333333333333333333333333333"
	digestD = "4444444444444444444444444444444444444444444444444444444444444444"
)

// oneOfEach is the shape every valid fixture below starts from: an
// artifact and a document about it, which is what a release ships.
func oneOfEach() []evidence.Entry {
	return []evidence.Entry{
		evidence.NewSubject("widget-x86_64.tar.gz", digestA, "go-binary", "linux-amd64"),
		evidence.NewEvidence("attestations-image.intoto.jsonl", digestB),
	}
}

// failWriter is a sink that always tears — the release's manifest is
// written to a real file under a real bundle, and a torn write there
// is the everyday disk fault.
type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errSink }

var errSink = errors.New("sink closed")

// TestEncodeWriteFailure: a half-written manifest is the one failure
// this document must never reach a bundle in. Every completeness walk
// reads it to learn what the release was supposed to contain, so a
// truncated one silently shrinks the obligation — the entries that
// never made it to disk are entries nothing will go looking for.
func TestEncodeWriteFailure(t *testing.T) {
	t.Parallel()

	m, err := evidence.New([]string{"go-binary"}, true, "1.0.0", oneOfEach())
	if err != nil {
		t.Fatalf("New = %v", err)
	}

	if err := m.Encode(failWriter{}); err == nil {
		t.Fatal("Encode to a failing writer succeeded, want error")
	}
}

// The writer-reader agreement, on the BYTES: a manifest New can build
// comes back identical through Parse, which is the property that
// makes the two legs one definition rather than two.
func TestRenderedManifestReadsBack(t *testing.T) {
	t.Parallel()

	m, err := evidence.New([]string{"go-binary", "oci-image"}, true, "1.40.0", oneOfEach())
	if err != nil {
		t.Fatalf("New = %v", err)
	}

	var rendered bytes.Buffer
	if encErr := m.Encode(&rendered); encErr != nil {
		t.Fatalf("Encode = %v", encErr)
	}

	back, err := evidence.Parse(rendered.Bytes())
	if err != nil {
		t.Fatalf("Parse(own bytes) = %v", err)
	}

	if *back.Schema != evidence.Schema || !*back.StoreVSA || *back.MachineryVersion != "1.40.0" {
		t.Errorf("round trip changed the facts: %+v", back)
	}

	if strings.Join(back.Classes, ",") != "go-binary,oci-image" {
		t.Errorf("classes = %v", back.Classes)
	}

	subjects := back.Subjects()
	if len(subjects) != 1 || subjects[0].Name != "widget-x86_64.tar.gz" || subjects[0].SHA256 != digestA {
		t.Errorf("subjects = %+v, want the artifact alone", subjects)
	}
}

// The population a repro walk judges is READ, never re-derived: the
// typing decides it, and a document typed as evidence stays out of it
// however it is named.
func TestSubjectsReadTheTypingAlone(t *testing.T) {
	t.Parallel()

	m, err := evidence.New([]string{"go-binary"}, true, "1.0.0", []evidence.Entry{
		// Named exactly like an artifact, typed as a document: the
		// name loses, because the type is the answer.
		evidence.NewEvidence("widget-x86_64.tar.gz", digestA),
		evidence.NewSubject("odd-name-no-convention-would-match", digestB, "go-binary", "linux-amd64"),
	})
	if err != nil {
		t.Fatalf("New = %v", err)
	}

	subjects := m.Subjects()
	if len(subjects) != 1 || subjects[0].Name != "odd-name-no-convention-would-match" {
		t.Fatalf("subjects = %+v", subjects)
	}
}

func TestNewRefusals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		classes []string
		version string
		want    string
	}{
		{"no classes", nil, "1.0.0", "required"},
		{"an empty class name", []string{"go-binary", ""}, "1.0.0", "no name"},
		{"a class declared twice", []string{"go-binary", "go-binary"}, "1.0.0", "declared twice"},
		{"a machinery version semver cannot read", []string{"go-binary"}, "release-3", "machineryVersion"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := evidence.New(tt.classes, true, tt.version, oneOfEach())
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("New = %v, want it to mention %q", err, tt.want)
			}
		})
	}
}

// TestNewRefusesReleaseAssetVerdicts: the writer cannot state a layout
// the reader refuses.
func TestNewRefusesReleaseAssetVerdicts(t *testing.T) {
	t.Parallel()

	const want = "evidence: storeVsa is false — a release's verdicts are read from the attestation" +
		" store, and one that publishes them as assets is not a shape this build reads"

	m, err := evidence.New([]string{"go-binary"}, false, "1.0.0", oneOfEach())
	if m != nil || err == nil || err.Error() != want {
		t.Fatalf("New = %+v, %v, want the layout refused with %q", m, err, want)
	}
}

// Every typing guard gets its own row. An entry that cannot be placed
// must refuse the manifest rather than default into a population —
// the failure mode this field exists to prevent — so each way of
// failing to place one is exercised here.
func TestEntryRefusals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		entries []evidence.Entry
		want    string
	}{
		{"no entries at all", nil, "lists nothing"},
		{
			"an entry naming no asset",
			[]evidence.Entry{evidence.NewSubject("", digestA, "go-binary", "linux-amd64")},
			"has no name",
		},
		{
			"an entry pinning no bytes",
			[]evidence.Entry{{Name: new("a.tar.gz"), Type: new(evidence.TypeBuildSubject)}},
			"has no sha256",
		},
		{
			"an entry whose digest is not one",
			[]evidence.Entry{evidence.NewSubject("a.tar.gz", "cafe", "go-binary", "linux-amd64")},
			"is not a sha256 digest",
		},
		{
			"an untyped entry",
			[]evidence.Entry{{Name: new("a.tar.gz"), SHA256: new(digestA)}},
			"has no type",
		},
		{
			"a type outside the closed vocabulary",
			[]evidence.Entry{{Name: new("a.tar.gz"), SHA256: new(digestA), Type: new("artefact")}},
			"is none of",
		},
		{
			"the same asset twice",
			[]evidence.Entry{
				evidence.NewSubject("a.tar.gz", digestA, "go-binary", "linux-amd64"),
				evidence.NewEvidence("a.tar.gz", digestB),
			},
			"appears twice",
		},
		{
			// What "twice" means for a registry subject (stele#329): the
			// same name at the same digest. The three rows after it are
			// the ways one name could carry two answers.
			"the same registry subject twice",
			[]evidence.Entry{
				evidence.NewRegistrySubject("ghcr.io/acme/widget", digestA, "go-binary", "image"),
				evidence.NewRegistrySubject("ghcr.io/acme/widget", digestA, "go-binary", "image"),
			},
			"appears twice at",
		},
		{
			"a registry subject named like an asset before it",
			[]evidence.Entry{
				evidence.NewSubject("widget.tgz", digestA, "go-binary", "linux-amd64"),
				evidence.NewRegistrySubject("widget.tgz", digestB, "go-binary", "npm"),
			},
			"one name, two places",
		},
		{
			"an asset named like a registry subject before it",
			[]evidence.Entry{
				evidence.NewRegistrySubject("widget.tgz", digestB, "go-binary", "npm"),
				evidence.NewEvidence("widget.tgz", digestA),
			},
			"one name, two places",
		},
		{
			"one registry name attributed to two classes",
			[]evidence.Entry{
				evidence.NewRegistrySubject("ghcr.io/acme/widget", digestA, "go-binary", "pg16"),
				evidence.NewRegistrySubject("ghcr.io/acme/widget", digestB, "oci-image", "pg17"),
			},
			"one name has one answer",
		},
		{
			// The target's own guard, from the writing side: the
			// constructor takes one, so the only way past it is a name
			// that says nothing — and an artifact no target claims falls
			// out of every target-scoped rebuild in silence.
			"an artifact whose target is a name that says nothing",
			[]evidence.Entry{evidence.NewSubject("a.tar.gz", digestA, "go-binary", "")},
			"has no target",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := evidence.New([]string{"go-binary", "oci-image"}, true, "1.0.0", tt.entries)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("New = %v, want it to mention %q", err, tt.want)
			}
		})
	}
}

// TestRegistrySubjectsAreTheirOwnPopulation: an artifact published
// somewhere other than the release's assets is read by exactly the
// walks that ask for it (stele#329). It is no asset, so it is in
// neither the build-subject population a rebuild compares against the
// assets nor the pins a checksum manifest is cross-checked against;
// it IS an artifact, so its class is read back like any other's. One
// repository at two digests — an image per runtime major — is two
// subjects under one name, and both survive.
func TestRegistrySubjectsAreTheirOwnPopulation(t *testing.T) {
	t.Parallel()

	m, err := evidence.New([]string{"go-binary", "oci-image"}, true, "1.0.0", append(oneOfEach(),
		evidence.NewRegistrySubject("ghcr.io/acme/widget", digestC, "oci-image", "pg16"),
		evidence.NewRegistrySubject("ghcr.io/acme/widget", digestD, "oci-image", "pg17"),
	))
	if err != nil {
		t.Fatalf("New = %v", err)
	}

	registry := m.RegistrySubjects()
	if len(registry) != 2 || registry[0].SHA256 != digestC || registry[1].Target != "pg17" {
		t.Fatalf("RegistrySubjects = %+v, want both digests in order", registry)
	}

	if got := m.Subjects(); len(got) != 1 || got[0].Name != "widget-x86_64.tar.gz" {
		t.Fatalf("Subjects = %+v, want the one asset artifact", got)
	}

	pins := m.Pins()
	if _, pinned := pins["ghcr.io/acme/widget"]; pinned || len(pins) != 2 {
		t.Fatalf("Pins = %v, want the two assets and no registry subject", pins)
	}

	classes := m.ArtifactClasses()
	if classes["ghcr.io/acme/widget"] != "oci-image" || classes["widget-x86_64.tar.gz"] != "go-binary" {
		t.Fatalf("ArtifactClasses = %v, want both artifacts attributed", classes)
	}
}

// manifestWith renders a manifest in the schema this build reads, over
// one entry's JSON.
func manifestWith(entry string) string {
	return `{"schema": 5, "classes": ["a"], "storeVsa": true, "machineryVersion": "1.0.0", "entries": [` + entry + `]}`
}

func TestParseRefusals(t *testing.T) {
	t.Parallel()

	const (
		pinned  = `"sha256": "` + digestA + `"`
		subject = `{"name": "a.tar.gz", ` + pinned + `, "type": "build-subject", "class": "a", "target": "linux-amd64"}`
	)

	if _, err := evidence.Parse([]byte(manifestWith(subject))); err != nil {
		t.Fatalf("Parse of the document the rows break = %v", err)
	}

	tests := []struct {
		name string
		doc  string
		want string
	}{
		{"not JSON", "not json", "evidence: jsonx: decode"},
		{
			"a manifest that names no schema",
			strings.Replace(manifestWith(subject), `"schema": 5, `, ``, 1), "evidence: jsonx: schema is absent",
		},
		{
			// The number is refused first, by itself: the rows below it
			// would each refuse a schema-4 document for a field.
			"a manifest in the schema before this one",
			strings.Replace(manifestWith(`{"name": "a.tar.gz"}`), `"schema": 5`, `"schema": 4`, 1),
			"evidence: jsonx: schema 4 is not the implemented schema 5",
		},
		{
			"a manifest in a schema above this one, with a key only that one has",
			strings.Replace(manifestWith(subject), `"schema": 5`, `"schema": 6, "platforms": []`, 1),
			"evidence: jsonx: schema 6 is not the implemented schema 5",
		},
		{
			"an absent field", strings.Replace(manifestWith(subject), `, "machineryVersion": "1.0.0"`, ``, 1),
			"evidence: classes, storeVsa and machineryVersion are all required",
		},
		{
			"an absent layout", strings.Replace(manifestWith(subject), `"storeVsa": true, `, ``, 1),
			"evidence: classes, storeVsa and machineryVersion are all required",
		},
		{
			"neither a layout nor a machinery version", `{"schema": 5, "classes": ["a"], "entries": []}`,
			"evidence: classes, storeVsa and machineryVersion are all required",
		},
		{
			"neither a layout nor a class", `{"schema": 5, "machineryVersion": "1.0.0", "entries": []}`,
			"evidence: classes, storeVsa and machineryVersion are all required",
		},
		{
			"verdicts published as release assets",
			strings.Replace(manifestWith(subject), `"storeVsa": true`, `"storeVsa": false`, 1),
			"evidence: storeVsa is false",
		},
		{"no entries", manifestWith(""), "evidence: entries is required"},
		{
			// The class rules, from the reader's side: every one is a
			// distinct way an artifact lands in a population it does
			// not belong to, or in none at all.
			"an artifact no class claims",
			manifestWith(`{"name": "a.tar.gz", ` + pinned + `, "type": "build-subject", "target": "any"}`),
			"has no class",
		},
		{
			"an artifact whose class the release never shipped",
			manifestWith(`{"name": "a.tar.gz", ` + pinned + `, "type": "build-subject", "class": "b", "target": "any"}`),
			"is not one this release declared",
		},
		{
			"a document claiming a class",
			manifestWith(`{"name": "sbom.spdx.json", ` + pinned + `, "type": "evidence", "class": "a"}`),
			"belongs to no one class",
		},
		{
			// The target rules, in the same directions the class has.
			"an artifact no target claims",
			manifestWith(`{"name": "a.tar.gz", ` + pinned + `, "type": "build-subject", "class": "a"}`),
			"has no target",
		},
		{
			"a document claiming a target",
			manifestWith(`{"name": "sbom.spdx.json", ` + pinned + `, "type": "evidence", "target": "linux-amd64"}`),
			"produced by no build leg",
		},
		{
			"a registry subject no class claims",
			manifestWith(`{"name": "ghcr.io/acme/widget", ` + pinned + `, "type": "registry-subject", "target": "image"}`),
			"has no class",
		},
		{
			"a registry subject no target claims",
			manifestWith(`{"name": "ghcr.io/acme/widget", ` + pinned + `, "type": "registry-subject", "class": "a"}`),
			"has no target",
		},
		{
			"a field outside the format", strings.Replace(manifestWith(subject), `"schema": 5`, `"schema": 5, "extra": 1`, 1),
			`unknown object member name "extra"`,
		},
		{
			"an entry field outside the format",
			manifestWith(`{"name": "a", ` + pinned + `, "type": "evidence", "size": 4}`),
			`unknown object member name "size"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			m, err := evidence.Parse([]byte(tt.doc))
			if m != nil || err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Parse = %+v, %v, want it to mention %q", m, err, tt.want)
			}
		})
	}
}

// The target answer, read from the manifest's own entries: every
// artifact carries the target that produced it, through the whole
// population and through a class-narrowed one, so a judge scoping to
// a declared target reads the answer rather than deriving a second.
func TestSubjectsCarryTheirTarget(t *testing.T) {
	t.Parallel()

	m, err := evidence.New([]string{"go-binary"}, true, "1.49.0", []evidence.Entry{
		evidence.NewSubject("tool-linux-amd64.tar.gz", digestA, "go-binary", "linux-amd64"),
		evidence.NewSubject("tool-darwin-arm64.tar.gz", digestB, "go-binary", "darwin-arm64"),
		evidence.NewEvidence("attestations.intoto.jsonl", digestC),
	})
	if err != nil {
		t.Fatalf("New = %v", err)
	}

	whole := m.Subjects()
	if len(whole) != 2 || whole[0].Target != "linux-amd64" || whole[1].Target != "darwin-arm64" {
		t.Errorf("Subjects = %+v, want each artifact with the target that produced it", whole)
	}

	scoped := m.SubjectsOf("go-binary")
	if len(scoped) != 2 || scoped[1].Target != "darwin-arm64" {
		t.Errorf("SubjectsOf = %+v, want the narrowing to keep each target", scoped)
	}
}

// The attribution, read from the manifest's own entries: every
// artifact maps to the class that built it, documents map to nothing
// because a document ABOUT a release belongs to no one class — which is
// what lets the demand be per artifact instead of the whole declared
// set (stele#206).
func TestArtifactClassesReadsTheAttribution(t *testing.T) {
	t.Parallel()

	m, err := evidence.New([]string{"go-binary", "source-archive"}, true, "1.48.0",
		[]evidence.Entry{
			evidence.NewSubject("tool-linux-amd64.tar.gz", digestA, "go-binary", "linux-amd64"),
			evidence.NewSubject("src-1.0.0.tar.gz", digestB, "source-archive", "any"),
			evidence.NewEvidence("attestations.intoto.jsonl", digestC),
		})
	if err != nil {
		t.Fatalf("New = %v", err)
	}

	got := m.ArtifactClasses()
	want := map[string]string{
		"tool-linux-amd64.tar.gz": "go-binary",
		"src-1.0.0.tar.gz":        "source-archive",
	}
	if len(got) != len(want) {
		t.Fatalf("ArtifactClasses = %+v, want %+v", got, want)
	}

	for artifact, class := range want {
		if got[artifact] != class {
			t.Errorf("%s attributed to %q, want %q", artifact, got[artifact], class)
		}
	}

	if _, named := got["attestations.intoto.jsonl"]; named {
		t.Error("a document ABOUT the release was attributed to a class")
	}
}

// The class answer, read from the manifest's own typing: a per-class
// population is the artifacts THAT class built and nothing else, a
// class that built nothing is an empty population, and the whole-release
// population is unchanged by the
// narrowing existing at all.
func TestSubjectsOfScopesToOneClass(t *testing.T) {
	t.Parallel()

	m, err := evidence.New([]string{"go-binary", "oci-image", "source-archive"}, true, "1.47.0",
		[]evidence.Entry{
			evidence.NewSubject("tool-linux-amd64.tar.gz", digestA, "go-binary", "linux-amd64"),
			evidence.NewSubject("tool-darwin-arm64.tar.gz", digestB, "go-binary", "darwin-arm64"),
			evidence.NewSubject("src-1.0.0.tar.gz", digestC, "source-archive", "any"),
			evidence.NewEvidence("attestations.intoto.jsonl", digestD),
		})
	if err != nil {
		t.Fatalf("New = %v", err)
	}

	if got := m.Subjects(); len(got) != 3 {
		t.Errorf("Subjects = %+v, want every artifact whatever built it", got)
	}

	got := m.SubjectsOf("go-binary")
	if len(got) != 2 || got[0].Name != "tool-linux-amd64.tar.gz" || got[1].SHA256 != digestB {
		t.Errorf("SubjectsOf(go-binary) = %+v", got)
	}

	// A class that publishes to a registry rather than the release
	// ships no assets. That is a population of zero, which seals
	// CANNOT_JUDGE downstream.
	if empty := m.SubjectsOf("oci-image"); len(empty) != 0 {
		t.Errorf("SubjectsOf(oci-image) = %+v, want an empty population", empty)
	}

	if !m.Declares("source-archive") || m.Declares("rust-binary") {
		t.Error("Declares does not read the manifest's own class list")
	}
}

// TestPinsReadsBothPopulations: the cross-check (stele#219) asks about
// every name the manifest pins, artifacts and documents alike, because
// the checksum manifest pins both and a disagreement over an evidence
// document is the same defect as one over an artifact.
func TestPinsReadsBothPopulations(t *testing.T) {
	t.Parallel()

	m, err := evidence.New([]string{"go-binary"}, true, "1.48.0", []evidence.Entry{
		evidence.NewSubject("tool-linux-amd64.tar.gz", digestA, "go-binary", "linux-amd64"),
		evidence.NewEvidence("attestations.intoto.jsonl", digestC),
	})
	if err != nil {
		t.Fatalf("New = %v", err)
	}

	got := m.Pins()
	want := map[string]string{
		"tool-linux-amd64.tar.gz":   digestA,
		"attestations.intoto.jsonl": digestC,
	}

	if len(got) != len(want) {
		t.Fatalf("Pins = %+v, want %+v", got, want)
	}

	for name, digest := range want {
		if got[name] != digest {
			t.Errorf("%s pins %q, want %q", name, got[name], digest)
		}
	}
}
