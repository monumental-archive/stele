// What a release holds where its publisher states no manifest: the forge
// lists it, and the policy may say which of the listed files its build
// claims (stele#765). DeriveRelease is the other derivation, for a policy
// whose evidence section says how a release states its contents.

package assert

import (
	"context"
	"fmt"
	"path"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/shipped"
	"github.com/monumental-archive/stele/internal/verify"
)

// ListedRelease reads what one release holds from the forge's listing: the
// artifacts the build claims, the attestations the release carries, and
// its inventory documents, which are the candidates of a release decision
// where the policy declares one.
// Nothing states a plan of them, so the inputs name none. An asset that
// could not be read refuses by name, wrapping the forge's own refusal: a
// list without it would be a shorter claim than the release's.
func ListedRelease(ctx context.Context, rel *ReleaseView, build *policy.Build) (*ReleaseInputs, error) {
	held, err := shipped.Read(ctx, rel.forge, rel.at.Owner, rel.at.Repo, rel.at.Tag)
	if err != nil {
		return nil, fmt.Errorf("the assets of %s are unreadable: %w", rel, err)
	}

	if len(held.Unread) > 0 {
		u := held.Unread[0]

		return nil, fmt.Errorf("asset %s of %s could not be read: %w", u.Asset.Name, rel, u.Err)
	}

	contents, err := SelectArtifacts(rel.at, held.Artifacts, build)
	if err != nil {
		return nil, err
	}

	out := &ReleaseInputs{Contents: *contents}

	for _, doc := range held.Of(shipped.Inventory) {
		sum, derr := shipped.Digest(ctx, rel.forge, rel.at.Owner, rel.at.Repo, rel.at.Tag, doc.Asset)
		if derr != nil {
			return nil, fmt.Errorf("asset %s of %s could not be read: %w", doc.Asset.Name, rel, derr)
		}

		out.SBOMs.Assets = append(out.SBOMs.Assets, verify.Subject{Name: doc.Asset.Name, SHA256: sum})
	}

	own, err := carried(held)
	if err != nil {
		return nil, fmt.Errorf("what %s carries: %w", rel, err)
	}

	out.Carried = own

	return out, nil
}

// carried is what the release carries of its own attestations. A bundle
// that signs a file's bytes, or anything else that is no in-toto
// statement, attests nothing and is left out.
func carried(held *shipped.Release) (verify.Carried, error) {
	type bundle struct {
		Envelope *struct {
			PayloadType *string `json:"payloadType"`
		} `json:"dsseEnvelope"`
	}

	attests := func(b *bundle) bool {
		return b.Envelope != nil && b.Envelope.PayloadType != nil && *b.Envelope.PayloadType == chain.StatementType
	}

	var out verify.Carried

	for _, doc := range held.Of(shipped.Bundle) {
		bundles, err := jsonx.DecodeForeignStream[jsonx.Raw](doc.Content)
		if err != nil {
			return verify.Carried{}, fmt.Errorf("reading the bundles of asset %s: %w", doc.Asset.Name, err)
		}

		for _, raw := range bundles {
			b, err := jsonx.DecodeForeign[bundle](raw)
			if err != nil {
				return verify.Carried{}, fmt.Errorf("reading the bundles of asset %s: %w", doc.Asset.Name, err)
			}

			if attests(b) {
				out.Bundles = append(out.Bundles, verify.StoredBundle{URI: doc.Asset.URL, Bundle: raw})
			}
		}
	}

	for _, doc := range held.Of(shipped.Envelope) {
		envelopes, err := jsonx.DecodeForeignStream[jsonx.Raw](doc.Content)
		if err != nil {
			return verify.Carried{}, fmt.Errorf("reading the envelopes of asset %s: %w", doc.Asset.Name, err)
		}

		out.Envelopes += len(envelopes)
	}

	return out, nil
}

// SelectArtifacts is which of the listed artifacts the build claims: the
// ones an entry of build.artifacts names, or every one where the policy
// declares none. It verifies nothing, so every depth of an audit and
// `verify release` hold a release to one selection. An entry that names no
// listed artifact is refused: a pattern that names nothing must not read
// as a release with nothing to verify.
func SelectArtifacts(c verify.Coords, listed []shipped.Artifact, build *policy.Build) (*verify.Contents, error) {
	out := &verify.Contents{Coverage: verify.CoverageListed, Origin: verify.OriginListing}

	if build == nil || build.Artifacts == nil {
		for _, a := range listed {
			out.Subjects = append(out.Subjects, verify.Subject{Name: a.Name, SHA256: a.SHA256})
		}

		return out, nil
	}

	out.Origin = verify.OriginDeclared
	claimed := map[string]bool{}

	for _, entry := range build.Artifacts {
		pattern := entry.For(c.Owner, c.Repo, c.Tag, c.Version())

		named, err := matching(pattern, listed)
		if err != nil {
			return nil, err
		}

		if len(named) == 0 {
			return nil, &claimError{entry: pattern, release: c.Slug() + "@" + c.Tag}
		}

		for _, name := range named {
			claimed[name] = true
		}
	}

	for _, a := range listed {
		if claimed[a.Name] {
			out.Subjects = append(out.Subjects, verify.Subject{Name: a.Name, SHA256: a.SHA256})
		} else {
			out.Unjudged++
		}
	}

	return out, nil
}

// claimError is a policy claiming a file the release does not hold: a
// fact about a release that was read, where every other refusal here is a
// read that could not be made.
type claimError struct{ entry, release string }

func (e *claimError) Error() string {
	return "build.artifacts entry " + e.entry + " names no asset of " + e.release
}

// matching names the listed artifacts one pattern matches.
func matching(pattern string, listed []shipped.Artifact) ([]string, error) {
	var out []string

	for _, a := range listed {
		matched, err := path.Match(pattern, a.Name)
		if err != nil {
			return nil, fmt.Errorf("build.artifacts entry %s: %w", pattern, err)
		}

		if matched {
			out = append(out, a.Name)
		}
	}

	return out, nil
}
