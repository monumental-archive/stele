package verify

import (
	"fmt"

	"github.com/monumental-archive/stele/internal/intoto"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/provenance"
)

// Peeker reads the payload a bundle carries, proving nothing. It is the
// half of a BundleVerifier that needs no trusted root: a TrustAdapter with
// no Verifier peeks.
type Peeker interface {
	Peek(bundleJSON []byte) ([]byte, error)
}

// PeekedBundle is what one stored or carried bundle says of itself. NOTHING
// it answers is proven: whoever wrote the bundle chose every word. It is
// for selecting the evidence to verify, and for asking whether any is
// published at all; a verdict rests on the verified payload alone.
type PeekedBundle struct {
	stmt *intoto.Statement
	// content is the digest of the bundle's JSON however it is written:
	// the forge serves a stored bundle re-serialised, so the same one
	// carried by the release has other bytes.
	content string
}

// PeekBundle reads one bundle without verifying it. A bundle with no
// in-toto statement in it is refused.
func PeekBundle(sb StoredBundle, p Peeker) (*PeekedBundle, error) {
	value, err := jsonx.Value(sb.Bundle)
	if err != nil {
		return nil, fmt.Errorf("unreadable bundle at %s: %w", sb.URI, err)
	}

	content, err := jsonx.Marshal(value)
	//mutants:unreachable empty_block 16 {...} {} what jsonx.Value decoded, jsonx.Marshal writes
	if err != nil {
		return nil, fmt.Errorf("unreadable bundle at %s: %w", sb.URI, err)
	}

	payload, err := p.Peek(sb.Bundle)
	if err != nil {
		return nil, fmt.Errorf("unreadable bundle at %s: %w", sb.URI, err)
	}

	stmt, err := intoto.Parse(payload)
	if err != nil {
		return nil, fmt.Errorf("bundle payload is not a statement: %w", err)
	}

	return &PeekedBundle{stmt: stmt, content: sha256Hex(content)}, nil
}

// IsProvenance reports whether the bundle claims to be build provenance.
// Other predicate types over the same subject (the VSA itself, VEX, a
// forge's release attestation) are other claims.
func (b *PeekedBundle) IsProvenance() bool {
	return b.stmt.PredicateType != nil && *b.stmt.PredicateType == provenance.PredicateType
}

// Digests are the sha256 digests the statement says it is about, in its
// own order. A subject named by another algorithm alone is not among them.
func (b *PeekedBundle) Digests() []string {
	var out []string

	for _, sub := range b.stmt.Subject {
		if digest, named := sub.Digest[intoto.AlgSHA256]; named {
			out = append(out, digest)
		}
	}

	return out
}
