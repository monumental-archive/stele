// What a release published somewhere other than its assets
// (stele#329): a container image or a registry package has no file
// beside the manifest, so no checksum manifest can name it. These rows
// hold the deep walk to reading it from the document that can, the
// evidence manifest, and to refusing only a release that names no
// subject of any kind.

package assert_test

import (
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/evidence"
	"github.com/monumental-archive/stele/internal/provenance"
	"github.com/monumental-archive/stele/internal/report"
)

const (
	imageName     = "ghcr.io/acme/widget"
	imageDigest   = "7777777777777777777777777777777777777777777777777777777777777777"
	documentBytes = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	// documentsOnly is the checksum manifest of a release whose every
	// artifact lives in a registry: it pins the documents about the
	// release and nothing else, correctly.
	documentsOnly = documentBytes + "  app.spdx.json\n" +
		documentBytes + "  attestations-image.intoto.jsonl\n" +
		documentBytes + "  evidence-manifest.json\n"
)

// statementLine renders one bundle line around a statement body.
func statementLine(subjects, predicateType string) string {
	stmt := `{"_type": "https://in-toto.io/Statement/v1", "subject": [` + subjects + `],` +
		`"predicateType": "` + predicateType + `", "predicate": {}}`

	return `{"dsseEnvelope": {"payload": "` + base64.StdEncoding.EncodeToString([]byte(stmt)) + `"}}`
}

// provenanceLine is a bundle line attesting provenance over one named
// subject — the only statement whose subjects are artifacts of the
// build by definition.
func provenanceLine(name, digest string) string {
	return statementLine(`{"name": "`+name+`", "digest": {"sha256": "`+digest+`"}}`, provenance.PredicateType)
}

// theInventory is the one document every fixture manifest lists, at
// the bytes the checksum manifest pins for it.
func theInventory() string {
	return manifestEntryPinned("app.spdx.json", "evidence", "", "", documentBytes)
}

// imageEntry is the registry-subject entry naming the fixture image.
func imageEntry() string {
	return manifestEntryPinned(imageName, evidence.TypeRegistrySubject, "oci-image", "image", imageDigest)
}

// imageOnlyForge is a release that shipped one image and no file: the
// class bundle attests provenance over it, the store holds its
// verdict, and the manifest is the row's own.
func imageOnlyForge(manifest string) *fakeForge {
	f := deepForge()
	f.assetBytes["widget@v1.0.0"]["checksums.txt"] = documentsOnly
	f.assetBytes["widget@v1.0.0"]["attestations-image.intoto.jsonl"] = provenanceLine(imageName, imageDigest)
	f.assetBytes["widget@v1.0.0"]["evidence-manifest.json"] = manifest
	f.store = map[string][]string{imageDigest: {bundleJSONL(vsaType)}}

	return f
}

// TestDepthImageOnlyRelease is the defect itself, measured on
// iiif-server v0.2.2 and release-lab v0.28.0 (.github#1168): both
// shipped an image alone, both were sound, and the deep walk refused
// both because their checksum manifest pinned only documents.
func TestDepthImageOnlyRelease(t *testing.T) {
	t.Parallel()

	t.Run("the manifest names the image, and the walk reads it", func(t *testing.T) {
		t.Parallel()

		deep := &fakeDeep{}

		rep := runDeepDemand(t, imageOnlyForge(pinningManifest(theInventory(), imageEntry())),
			deep, enrichedDeepPolicy(t)).rep
		if rep.Verdict() != report.VerdictPass {
			t.Fatalf("verdict = %s, findings: %+v", rep.Verdict(), rep.Findings())
		}

		if !slices.Equal(deep.names, []string{imageName}) {
			t.Fatalf("the engine was handed %v, want the image alone", deep.names)
		}

		// The manifest attributed it, so it owes its class's names in
		// full.
		if got := deep.demands[0].ByArtifact[imageName]; !slices.Equal(got, []string{"base-images"}) {
			t.Fatalf("the image owes %v, want its class's enrichment", got)
		}
	})
}

// TestDepthNoSubjectOfAnyKind: the refusal the image-only release used
// to trip is still owed by a release that genuinely claims nothing —
// asked once, with both halves in hand.
func TestDepthNoSubjectOfAnyKind(t *testing.T) {
	t.Parallel()

	f := imageOnlyForge(pinningManifest(theInventory()))
	// A verdict statement names the image; no provenance does.
	f.assetBytes["widget@v1.0.0"][imageBundle] = statementLine(
		`{"name": "`+imageName+`", "digest": {"sha256": "`+imageDigest+`"}}`, vsaType,
	)

	deep := &fakeDeep{}

	want := []string{"widget@v1.0.0 deep: the release names no artifact subjects — checksums.txt pins no artifact and" +
		" the evidence manifest names none: a release that claims nothing verifies nothing"}
	if got := said(runDeepDemand(t, f, deep, enrichedDeepPolicy(t)).rep); !slices.Equal(got, want) {
		t.Fatalf("findings = %q, want %q", got, want)
	}

	if len(deep.releasePins) != 0 {
		t.Fatal("the engine ran over a release that names no subject")
	}
}

// TestDepthMixedRelease: the half of the defect nothing reported. A
// release shipping a file AND an image had the image dropped from the
// deep subject set in silence (measured on release-lab v0.28.1:
// fourteen tarballs verified, six images and a package never asked
// about). Both populations now reach the engine, each exactly once.
func TestDepthMixedRelease(t *testing.T) {
	t.Parallel()

	const artifact = "widget-v1.0.0.tar.gz"

	mixed := func(manifest string) *fakeForge {
		f := deepForge()
		f.assetBytes["widget@v1.0.0"]["attestations-image.intoto.jsonl"] = provenanceLine(artifact, subjectDigest) +
			"\n" + provenanceLine(imageName, imageDigest)
		f.assetBytes["widget@v1.0.0"]["evidence-manifest.json"] = manifest
		f.store[imageDigest] = []string{bundleJSONL(vsaType)}

		return f
	}

	file := manifestEntryPinned(artifact, "build-subject", "oci-image", "linux-amd64", subjectDigest)

	t.Run("the file, then the image", func(t *testing.T) {
		t.Parallel()

		deep := &fakeDeep{}

		rep := runDeepDemand(t, mixed(pinningManifest(file, imageEntry())), deep, enrichedDeepPolicy(t)).rep
		if rep.Verdict() != report.VerdictPass {
			t.Fatalf("verdict = %s, findings: %+v", rep.Verdict(), rep.Findings())
		}

		if !slices.Equal(deep.names, []string{artifact, imageName}) {
			t.Fatalf("the engine was handed %v, want the file then the image", deep.names)
		}
	})
}

// TestDepthManifestSubjectsCrossCheck: where the manifest claims what
// the release published, the release's own provenance is held against
// the claim. A list read back out of the proofs can only say the
// proofs that exist are sound; this is the other direction — an
// artifact the evidence attests and neither pinning document names.
func TestDepthManifestSubjectsCrossCheck(t *testing.T) {
	t.Parallel()

	registered := pinningManifest(theInventory(), imageEntry())

	t.Run("an attested subject the release does not claim", func(t *testing.T) {
		t.Parallel()

		const stray = "8888888888888888888888888888888888888888888888888888888888888888"

		f := imageOnlyForge(registered)
		f.assetBytes["widget@v1.0.0"]["attestations-image.intoto.jsonl"] = provenanceLine(imageName, imageDigest) +
			"\n" + provenanceLine(imageName, stray)
		f.store[stray] = []string{bundleJSONL(vsaType)}

		deep := &fakeDeep{}

		rep := runDeepDemand(t, f, deep, enrichedDeepPolicy(t)).rep

		got := rep.Findings()
		if len(got) != 1 || got[0].Assertion != "manifest:subjects" ||
			!strings.Contains(got[0].Detail, imageName+" (sha256:"+stray+")") {
			t.Fatalf("findings = %+v, want one manifest:subjects finding naming the stray digest", got)
		}

		// The claim is still what gets verified: the cross-check
		// reports the disagreement, it does not widen the subject set.
		if !slices.Equal(deep.names, []string{imageName}) {
			t.Fatalf("the engine was handed %v, want the claimed subject alone", deep.names)
		}
	})

	t.Run("a class bundle that cannot be read", func(t *testing.T) {
		t.Parallel()

		f := imageOnlyForge(registered)
		f.assetErr = map[string]error{
			"widget@v1.0.0/attestations-image.intoto.jsonl": errors.New("asset fetch failed"),
		}

		rep := runDeepDemand(t, f, &fakeDeep{}, enrichedDeepPolicy(t)).rep

		if !hasFinding(rep, "manifest:subjects", "attestations-image.intoto.jsonl is unreadable") {
			t.Fatalf("findings = %+v, want manifest:subjects to say it could not cross-check", rep.Findings())
		}
	})

	t.Run("a release that agrees with itself records the check and passes", func(t *testing.T) {
		t.Parallel()

		rep := runDeepDemand(t, imageOnlyForge(registered), &fakeDeep{}, enrichedDeepPolicy(t),
			report.Declared("widget@v1.0.0", "manifest:subjects", "debt.txt:1")).rep

		// Judged and clean, so an excuse written against it is STALE —
		// which is how the journal proves the check ran.
		if doc := encoded(t, rep); !strings.Contains(doc, "staleExceptions") {
			t.Fatalf("manifest:subjects was not judged on a manifest that names registry subjects:\n%s", doc)
		}
	})
}

// TestDepthProvenanceThatNamesNoSubject: a provenance subject the walk
// cannot hold against the claim — no name, or no sha256 digest — is said
// under the cross-check, never quietly left out of it.
func TestDepthProvenanceThatNamesNoSubject(t *testing.T) {
	t.Parallel()

	for name, subject := range map[string]string{
		"no name":          `{"digest": {"sha256": "` + imageDigest + `"}}`,
		"an empty name":    `{"name": "", "digest": {"sha256": "` + imageDigest + `"}}`,
		"no sha256 digest": `{"name": "` + imageName + `", "digest": {"sha512": "abc"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := imageOnlyForge(pinningManifest(theInventory(), imageEntry()))
			f.assetBytes["widget@v1.0.0"][imageBundle] = statementLine(subject, provenance.PredicateType)

			rep := runDeepDemand(t, f, &fakeDeep{}, enrichedDeepPolicy(t)).rep
			if !hasFinding(rep, "manifest:subjects",
				imageBundle+": bundle line 1: a provenance subject carries no name or no sha256 digest") {
				t.Fatalf("findings = %+v, want manifest:subjects to name the line", rep.Findings())
			}
		})
	}
}

// hasFinding reports whether the report carries a finding under the
// assertion whose detail mentions the text.
func hasFinding(rep *report.Report, assertion, mention string) bool {
	for _, f := range rep.Findings() {
		if f.Assertion == assertion && strings.Contains(f.Detail, mention) {
			return true
		}
	}

	return false
}
