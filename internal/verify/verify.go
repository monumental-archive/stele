// Package verify is the verification engine behind `stele verify` —
// the read-only, fail-closed core that replaces the canon's bash
// verifier. Its design rule is #208 made structural: a verdict type
// (ReleaseVerdict, VSAVerdict, ChainVerdict) has unexported fields
// and exactly one constructor, the function that performed every
// check — so downstream code (the emit verb's VSA assembly, the
// level report) cannot hold a verdict the checks did not return.
//
// Org conventions enter through the policy; effects enter through
// the Store, HistorySource and BundleVerifier interfaces so every guard
// branch is reachable from a table test (the repo law). Spec
// constants live in the spec packages this engine composes.
package verify

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/trust"
)

// Logf receives the engine's progress lines. The caller owns the
// stream and its failure handling — a CLI that must not report
// success after failing to write latches errors in the closure.
type Logf func(format string, args ...any)

// Coords names the release under verification —
// the verification subject every expectation is derived from,
// never the verifier's own identity (docs/policy-schema.md,
// disagreement 2).
type Coords struct {
	Owner string
	Repo  string
	Tag   string
}

// Slug is the owner/repo form GitHub APIs and policies speak.
func (c Coords) Slug() string { return c.Repository().Slug() }

// Version is the tag without its leading v — the org convention
// linking the two, applied in one place.
func (c Coords) Version() string { return strings.TrimPrefix(c.Tag, "v") }

// Repository is the repository the coordinates name, without the
// release: what a source chain is verified for.
func (c Coords) Repository() Repository { return Repository{Owner: c.Owner, Name: c.Repo} }

// Repository names one repository and nothing else. A source chain
// belongs to a branch and its links are signed per commit, before any
// tag exists, so the chain walk takes this and a release cannot reach
// it.
type Repository struct {
	Owner string
	Name  string
}

// Slug is the owner/repo form GitHub APIs and policies speak.
func (r Repository) Slug() string { return r.Owner + "/" + r.Name }

// Expand substitutes the two placeholders a repository can fill,
// {owner} and {repo} — the one expansion of the policy's source
// templates, shared by the emitter, the walk and every read of a
// chain. The loader admits no other placeholder in those fields.
func (r Repository) Expand(tmpl string) string {
	return strings.NewReplacer("{owner}", r.Owner, "{repo}", r.Name).Replace(tmpl)
}

// validate refuses a repository that could not be one: every
// expectation of a chain is substituted from it.
func (r Repository) validate() error {
	if !nameRE.MatchString(r.Owner) || !nameRE.MatchString(r.Name) {
		return fmt.Errorf("verify: owner/repo %q/%q is not a plausible repository", r.Owner, r.Name)
	}

	return nil
}

// Subject is one released artifact: a file's name or an image's
// untagged reference, and the sha256 the release claims for it.
type Subject struct {
	Name   string
	SHA256 string
}

// Pins are the commit digests the roots of trust are pinned at for
// this invocation — derived from the consuming tree or supplied
// explicitly, never read from the policy (the #314 lesson).
// Signer pins the signer's tree; Machinery pins the tree of the
// repository carrying the shared release machinery — the verifier
// and decision workflows. A repository carrying its own machinery
// pins its own tree.
type Pins struct {
	Signer    string
	Machinery string
}

// StoredBundle is one attestation bundle as fetched: the raw bundle
// JSON and the URI it was fetched from, kept together so the verdict
// can name its evidence by address (inputAttestations).
type StoredBundle struct {
	URI    string
	Bundle []byte
}

// Store fetches the attestation bundles published for one artifact
// digest — the same API a stranger queries, which is what makes a
// fetch here also a persistence proof. The engine reads one through a
// StoreView, so an implementation need remember nothing.
type Store interface {
	Bundles(ctx context.Context, slug, sha256Hex string) ([]StoredBundle, error)
}

// BundleVerifier is the cryptographic boundary, interface-shaped so
// the engine's guards are table-testable. Attestation proves a DSSE
// bundle and returns the signed statement bytes; Blob proves a
// message-signature bundle over artifact bytes the caller already
// holds. Both bind the given sha256 and the exact identity. Peek
// returns a bundle's payload UNVERIFIED, for selection only — the
// engine never judges peeked bytes.
type BundleVerifier interface {
	Attestation(bundleJSON []byte, id trust.Identity, sha256Hex string) (*trust.Verified, error)
	Blob(bundleJSON []byte, id trust.Identity, sha256Hex string) (*trust.Verified, error)
	Peek(bundleJSON []byte) ([]byte, error)
	// LoggedAt is the moment a transparency log observed a verified
	// signing — what the source-signing rule's until is judged by.
	LoggedAt(v *trust.Verified) (time.Time, error)
}

// WorkflowVerifier proves a DSSE bundle another run signed, under a
// trust.WorkflowIdentity: the signer named by its workflow at any ref,
// every other anchor exact (stele#402). Separate from BundleVerifier
// so a caller proving what its own run signed — where the signer
// commit is known and Identity pins it — cannot reach it by accident.
type WorkflowVerifier interface {
	AttestationFromWorkflow(bundleJSON []byte, id *trust.WorkflowIdentity, sha256Hex string) (*trust.Verified, error)
}

// serverURL is the host every GitHub Actions identity URI lives
// under — part of the buildType's semantics, so code, not policy.
const serverURL = "https://github.com"

var (
	tagRE   = regexp.MustCompile(`^v[0-9A-Za-z.+-]+$`)
	nameRE  = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	hex40RE = regexp.MustCompile(`^[0-9a-f]{40}$`)
	hex64RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// Any fully qualified ref: the caller may fetch the branch into a
	// local mapping (the audit's refs/sa/main); the BRANCH the policy
	// judges is named separately.
	refRE = regexp.MustCompile(`^refs/.+$`)
)

// PlausibleTag reports whether tag could name a release: the one rule
// every leg that puts a caller's tag into an address holds it to.
func PlausibleTag(tag string) bool { return tagRE.MatchString(tag) }

// QualifiedRef refuses a branch ref that is not fully qualified. A walk
// takes a history and never sees a ref, so the leg that is handed one
// holds it to this before it takes the history.
func QualifiedRef(ref string) error {
	if !refRE.MatchString(ref) {
		return fmt.Errorf("verify: ref %q is not a fully qualified branch ref", ref)
	}

	return nil
}

// validateCoords refuses coordinates that could not name a release:
// every downstream expectation is substituted from these, so a
// malformed coordinate is a malformed expectation.
func validateCoords(c Coords) error {
	if err := c.Repository().validate(); err != nil {
		return err
	}

	if !tagRE.MatchString(c.Tag) {
		return fmt.Errorf("verify: tag %q is not a plausible release tag", c.Tag)
	}

	return nil
}

// validateSubjects refuses a manifest that could not have come from
// sha256sum, and an empty one: an empty proof is not a proof.
func validateSubjects(subjects []Subject) error {
	if len(subjects) == 0 {
		return errors.New("verify: no subjects — an empty proof is not a proof")
	}

	for i, s := range subjects {
		if !hex64RE.MatchString(s.SHA256) {
			return fmt.Errorf("verify: subject %d digest is not 64 lowercase hex", i)
		}

		if s.Name == "" || strings.ContainsAny(s.Name, " \t\r\n") {
			return fmt.Errorf("verify: subject %d name is empty or carries whitespace", i)
		}
	}

	return nil
}

// Expand substitutes the policy template vocabulary for one release —
// the one expansion every leg that writes or judges a templated field
// uses, so an emitter and the verifier judging its output cannot
// expand the same template two ways.
func Expand(tmpl string, c Coords) string { return expand(tmpl, c) }

// expand substitutes the policy template vocabulary — verbatim,
// nothing else interpolated (docs/policy-schema.md).
func expand(tmpl string, c Coords) string {
	return strings.NewReplacer(
		"{owner}", c.Owner,
		"{repo}", c.Repo,
		"{tag}", c.Tag,
		"{version}", c.Version(),
	).Replace(tmpl)
}

// ReleaseResource is the release's resource URI: the policy's
// build.resourceUri expanded for the coordinates — the one definition
// the release verdict names and any other document speaking for the
// whole release names too (stele#397's release view).
func ReleaseResource(p *policy.Policy, c Coords) (string, error) {
	if p.Build == nil || p.Build.ResourceURI == nil {
		return "", errors.New("verify: the policy declares no build.resourceUri — the release names no resource")
	}

	return expand(*p.Build.ResourceURI, c), nil
}

// expandWorkflow substitutes the identity-role placeholders (#82):
// a workflow identity templated `{owner}/{repo}/…` names the
// repository under verification's own workflow — the self-attesting
// topology. Only owner and repo: identities are roles, not per-tag
// wildcards (the policy loader enforces the vocabulary).
func expandWorkflow(workflow string, c Coords) string {
	return c.Repository().Expand(workflow)
}

// workflowSAN renders the certificate identity a workflow signs
// under: its path on the given host, at an exact ref. Exact — a ref
// wildcard here would turn the identity check into a suggestion.
func workflowSAN(workflow, ref string) string {
	return serverURL + "/" + workflow + "@" + ref
}

// identityRef derives the exact ref a trusted workflow's certificate
// carries for this release. A workflow living in the repository
// UNDER verification runs as that repo's own workflow at the release
// tag; a foreign consumer reaches it through a commit-pinned uses:.
// Deterministic — never a try-each: which world applies is a fact of
// the coordinates, and the commit binding is asserted separately via
// the certificate's signer digest in both worlds.
func identityRef(workflow string, c Coords, pin string) string {
	if strings.HasPrefix(workflow, c.Slug()+"/") {
		return "refs/tags/" + c.Tag
	}

	return pin
}

// sha256Hex is the one digest rendering the engine compares — the
// chain format's, shared with the emit leg (.github#434 rule 1).
func sha256Hex(b []byte) string {
	return chain.SHA256Hex(b)
}
