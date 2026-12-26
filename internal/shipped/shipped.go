// Package shipped says what a release published: the one reader of a
// release's assets.
//
// The forge lists the assets and states each one's size and digest. An
// asset is asked what it is by its first bytes, and only one that could
// be a document is read whole. A document is one because it says so in
// its own members, never because of its name or the type its uploader
// gave it. Everything else is an artifact, whatever its size, and is
// never downloaded to learn that.
//
// It judges nothing and reads no policy: which artifacts owe what is
// its callers' to say.
package shipped

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/sha256sum"
)

// Kind is what a document says it is.
type Kind string

// The documents a release publishes about itself.
const (
	// DigestManifest is a checksum file: every line a sha256sum record.
	DigestManifest Kind = "digest manifest"
	// EvidenceManifest has the members of the manifest internal/evidence
	// defines. evidence.Parse says whether this build reads it: one in
	// another format is still this document.
	EvidenceManifest Kind = "evidence manifest"
	// Inventory is an SPDX or a CycloneDX document.
	Inventory Kind = "inventory"
	// Bundle is a Sigstore bundle, over an attestation or over a file's
	// own bytes, or a JSON-lines file of them.
	Bundle Kind = "Sigstore bundle"
	// Envelope is an attestation's DSSE envelope with no bundle around
	// it, or a JSON-lines file of them.
	Envelope Kind = "attestation envelope"
	// SignedStatement is a statement and the bundle that signs it, in
	// this module's own envelope: a source verdict is published as one.
	SignedStatement Kind = "signed statement"
	// TriageDecision is an OpenVEX document.
	TriageDecision Kind = "triage decision"
)

// Release is everything one release published. Every asset the forge
// lists is in exactly one of the three, each in the forge's own order.
type Release struct {
	Artifacts []Artifact
	Documents []Document
	Unread    []Unread
}

// Artifact is an asset that is no document about the release.
type Artifact struct {
	Name string
	// SHA256 is the digest of its bytes, lowercase hex: see Digest.
	SHA256 string
}

// Document is an asset that is evidence about the release.
type Document struct {
	// Asset is the document as the forge lists it.
	Asset gh.ReleaseAsset
	Kind  Kind
	// Content is its text, without the byte-order mark it may open with.
	Content []byte
}

// Unread is an asset that could not be read far enough to say what it
// is, or an artifact whose digest could not be taken.
type Unread struct {
	Asset gh.ReleaseAsset
	Err   error
}

// Of lists the documents of one kind.
func (r *Release) Of(kind Kind) []Document {
	var out []Document

	for _, d := range r.Documents {
		if d.Kind == kind {
			out = append(out, d)
		}
	}

	return out
}

// Read says what the release at tag published. Its error is the forge's
// refusal to list the assets; an asset that could not be read is in the
// answer, with its own.
func Read(ctx context.Context, forge gh.AssetReader, owner, repo, tag string) (*Release, error) {
	assets, err := forge.ReleaseAssets(ctx, owner, repo, tag)
	if err != nil {
		return nil, err
	}

	var out Release

	for _, asset := range assets {
		doc, found, err := document(ctx, forge, owner, repo, tag, asset)
		if err != nil {
			out.Unread = append(out.Unread, Unread{Asset: asset, Err: err})

			continue
		}

		if found {
			out.Documents = append(out.Documents, doc)

			continue
		}

		sum, err := Digest(ctx, forge, owner, repo, tag, asset)
		if err != nil {
			out.Unread = append(out.Unread, Unread{Asset: asset, Err: err})

			continue
		}

		out.Artifacts = append(out.Artifacts, Artifact{Name: asset.Name, SHA256: sum})
	}

	return &out, nil
}

// Digest is the sha256 of a listed asset, lowercase hex: the one the
// forge states, or the one taken of the bytes it serves where it states
// none.
func Digest(ctx context.Context, forge gh.AssetReader, owner, repo, tag string, asset gh.ReleaseAsset) (string, error) {
	if asset.SHA256 != "" {
		return asset.SHA256, nil
	}

	return forge.AssetSHA256(ctx, owner, repo, tag, asset)
}

// headSize is how much of an asset is read to ask what it is: enough for
// the first record of a checksum file, whose name no forge lets grow
// this long.
const headSize = 512

// document is the asset as the document it says it is; found is false
// for an asset that is none.
func document(
	ctx context.Context, forge gh.AssetReader, owner, repo, tag string, asset gh.ReleaseAsset,
) (Document, bool, error) {
	head, err := forge.AssetHead(ctx, owner, repo, tag, asset.Name, headSize)
	if err != nil || !candidate(head) {
		return Document{}, false, err
	}

	raw, err := forge.Asset(ctx, owner, repo, tag, asset.Name)
	if err != nil {
		return Document{}, false, err
	}

	// Part of a document is not a file that is no document.
	if int64(len(raw)) != asset.Size {
		return Document{}, false, fmt.Errorf(
			"the forge served %d byte(s) of the %d its listing states", len(raw), asset.Size,
		)
	}

	content := text(raw)
	kind, found := kindOf(content)

	return Document{Asset: asset, Kind: kind, Content: content}, found, nil
}

// text is what a file holds after the byte-order mark some editors open
// one with. No reader of these formats takes the mark.
func text(raw []byte) []byte { return bytes.TrimPrefix(raw, []byte("\ufeff")) }

// whitespace is ASCII's.
const whitespace = " \t\n\v\f\r"

// candidate reports whether an asset that opens with head could be a
// document: a JSON object, or a checksum file.
func candidate(head []byte) bool {
	opening := bytes.TrimLeft(text(head), whitespace)
	if bytes.HasPrefix(opening, []byte("{")) {
		return true
	}

	line, _, _ := bytes.Cut(opening, []byte("\n"))

	return isDigestManifest(line)
}

// isDigestManifest reports whether the text is sha256sum records and
// nothing else, and at least one.
func isDigestManifest(content []byte) bool {
	records, err := sha256sum.Parse(string(content))

	return err == nil && len(records) > 0
}

// isSignedStatement reports whether the text is the envelope the chain
// ledger and a source verdict carry a signed statement in.
func isSignedStatement(content []byte) bool {
	env, err := jsonx.DecodeForeign[chain.Envelope](content)

	return err == nil && env.PayloadType != nil && env.Statement != nil && env.Bundle != nil
}

// members is a JSON object by its top-level members, each left as it is
// written.
type members map[string]jsonx.Raw

// has reports whether the object has every one of the members named.
func (m members) has(names ...string) bool {
	for _, name := range names {
		if _, there := m[name]; !there {
			return false
		}
	}

	return true
}

// kindOf is what a document says it is; false is a file that is none of
// them.
func kindOf(content []byte) (Kind, bool) {
	if isDigestManifest(content) {
		return DigestManifest, true
	}

	if isSignedStatement(content) {
		return SignedStatement, true
	}

	if whole, err := jsonx.DecodeForeign[members](content); err == nil {
		return declared(*whole)
	}

	// A JSON-lines file is one value a line, and signatures are what a
	// release publishes that way.
	line, _, _ := bytes.Cut(bytes.TrimLeft(content, whitespace), []byte("\n"))

	first, err := jsonx.DecodeForeign[members](line)
	if err != nil {
		return "", false
	}

	return signed(*first)
}

// declared is what one JSON object says it is by its members.
func declared(doc members) (Kind, bool) {
	switch {
	case doc.has("spdxVersion"), doc.has("bomFormat"):
		return Inventory, true
	case doc.has("schema", "classes", "entries"):
		return EvidenceManifest, true
	case isOpenVEX(doc["@context"]):
		return TriageDecision, true
	}

	return signed(doc)
}

// openVEX is the namespace every version of the OpenVEX context is under.
const openVEX = "https://openvex.dev/ns"

// isOpenVEX reports whether a document's @context is OpenVEX's.
func isOpenVEX(declared jsonx.Raw) bool {
	uri, err := jsonx.DecodeForeign[string](declared)

	return err == nil && strings.HasPrefix(*uri, openVEX)
}

// signed is which form of signature one JSON object is.
func signed(doc members) (Kind, bool) {
	switch {
	case doc.has("verificationMaterial", "dsseEnvelope"), doc.has("verificationMaterial", "messageSignature"):
		return Bundle, true
	case doc.has("payloadType", "payload", "signatures"):
		return Envelope, true
	}

	return "", false
}
