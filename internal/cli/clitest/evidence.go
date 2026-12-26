package clitest

import (
	"context"
	_ "embed"
	"encoding/base64"
	"errors"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/evidence"
	"github.com/monumental-archive/stele/internal/gh/ghtest"
	"github.com/monumental-archive/stele/internal/policyfile"
)

// evidenceSection is the evidence section the recorded organisation's
// policy declares.
//
//go:embed evidence-section.txt
var evidenceSection string

// Snapshot is a replayable organisation on disk: the snapshot directory,
// and the policy it is judged by.
type Snapshot struct {
	Dir, Policy string
}

// What the recorded release holds: the digest of its one artifact, the
// commit it pins the machinery at, and the commit the machinery pins the
// signer at.
const (
	RecordedSHA       = "5555555555555555555555555555555555555555555555555555555555555555"
	RecordedMachinery = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	RecordedSigner    = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// EvidenceSnapshot records one conforming release of acme/widget, and
// the policy it is judged by. rewrite, when given, changes the files,
// each under its path, before they are written: a variant is built and
// never patched afterwards.
func EvidenceSnapshot(tb testing.TB, rewrite func(files map[string]string)) Snapshot {
	tb.Helper()

	const release = "snap/acme/widget/releases/v1.0.0/"

	statement := `{"_type": "https://in-toto.io/Statement/v1",` +
		`"subject": [{"name": "app", "digest": {"sha256": "` + RecordedSHA + `"}}],` +
		`"predicateType": "https://slsa.dev/verification_summary/v1", "predicate": {}}`
	bundle := `{"dsseEnvelope": {"payload": "` + base64.StdEncoding.EncodeToString([]byte(statement)) + `"}}`

	files := map[string]string{
		"snap/acme/repos.json":       `[{"name": "widget"}]`,
		"snap/acme/widget/tags.json": `["v1.0.0"]`,
		release + "assets.json": string(MustMarshal(tb, ghtest.Listing([]string{
			"evidence-manifest.json", "app.spdx.json", "checksums.txt", "attestations-image.intoto.jsonl",
		}, nil))),
		release + "assets/evidence-manifest.json": `{"schema": ` + strconv.Itoa(evidence.Schema) +
			`, "classes": ["oci-image"], "storeVsa": true, "machineryVersion": "9.9.9", "entries": [` +
			`{"name": "app.tar.gz", "sha256": "` + RecordedSHA + `", "type": "build-subject", ` +
			`"class": "oci-image", "target": "linux-amd64"}]}`,
		release + "assets/attestations-image.intoto.jsonl":       bundle,
		"snap/acme/widget/attestations/" + RecordedSHA + ".json": `[` + bundle + `]`,
		"policy.json": `{` + MinimalMembers + `, ` + strings.TrimSpace(evidenceSection) + `}`,
	}

	if rewrite != nil {
		rewrite(files)
	}

	dir := tb.TempDir()
	WriteTree(tb, dir, files)

	return Snapshot{Dir: filepath.Join(dir, "snap"), Policy: filepath.Join(dir, "policy.json")}
}

// Deep is the recorded release as a walk at full depth reads it, with
// the trusted root such a run is handed.
type Deep struct {
	Snapshot

	Root string
}

// DeepSnapshot is EvidenceSnapshot with what verifying the release itself
// reads: its checksum manifest, the two trees its signing pins come from,
// and a policy that declares the trust it is judged by.
func DeepSnapshot(tb testing.TB, rewrite func(files map[string]string)) Deep {
	tb.Helper()

	snap := EvidenceSnapshot(tb, func(files map[string]string) {
		tb.Helper()

		if rewrite != nil {
			rewrite(files)
		}

		declared := MustMarshal(tb, PolicyObject(tb, files["policy.json"])["evidence"])
		doc := WithSections(tb, Policy, `"evidence": `+string(declared))

		p, err := policyfile.Load([]byte(doc))
		if err != nil {
			tb.Fatalf("the snapshot's policy does not load: %v", err)
		}

		stub := *p.Evidence.Publish.StubPath
		//mutants:equivalent string_literal 60 "acme" "" the policy names one signer for every repository
		//mutants:equivalent string_literal 68 "widget" "" the policy names one signer for every repository
		signer := p.Verify().Trust.Provenance.SignerWorkflow.For("acme", "widget")
		calls := func(workflow, pin string) string { return "jobs:\n  call:\n    uses: " + workflow + "@" + pin }

		// A snapshot holds a file's path as one escaped segment.
		pinned := "snap/acme/widget/files/v1.0.0/" + url.PathEscape(stub)
		machinery := "snap/acme/canon/files/" + RecordedMachinery + "/" + url.PathEscape(stub)

		files["policy.json"], files["root.json"] = doc, `{}`
		files["snap/acme/widget/releases/v1.0.0/assets/checksums.txt"] = RecordedSHA + "  app.tar.gz\n"
		files[pinned] = calls(*p.Evidence.Publish.StubUses+stub, RecordedMachinery)
		files[machinery] = calls(signer, RecordedSigner)
	})

	return Deep{Snapshot: snap, Root: filepath.Join(filepath.Dir(snap.Dir), "root.json")}
}

// NoPins is the tag resolver of a run that is to resolve no pin through a
// tag: asking it is refused.
type NoPins struct{}

// TagCommit implements assert.TagResolver.
func (NoPins) TagCommit(context.Context, string, string, string) (string, error) {
	return "", errors.New("this test resolves no release pin")
}
