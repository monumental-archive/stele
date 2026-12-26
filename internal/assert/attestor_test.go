package assert_test

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// TestStoreAttestor pins the rule that decides whether a stored
// attestation counts: it must verify, carry the required predicate,
// and (when pins are given) be signed from one of them.
func TestStoreAttestor(t *testing.T) {
	t.Parallel()

	one := []jsonx.Raw{jsonx.Raw(`{"bundle": 1}`)}
	pin := strings.Repeat("a", 40)

	tests := []struct {
		name      string
		forge     heldStore
		bv        attestorBV
		pins      []string
		predicate string
		wantErr   string
	}{
		{
			"a verifying bundle with no pin required passes",
			heldStore{bundles: one},
			attestorBV{payload: okStatement},
			nil, "", "",
		},
		{
			"a bundle signed anywhere passes with no pin required",
			heldStore{bundles: one},
			attestorBV{payload: okStatement, pin: pin},
			nil, "", "",
		},
		{
			"a statement that names no predicate refuses the required one",
			heldStore{bundles: one},
			attestorBV{payload: "{}"},
			nil,
			"https://acme.example/approval/v1", "predicate type is not",
		},
		{
			"a bundle whose predicate sorts after the required one refuses",
			heldStore{bundles: one},
			attestorBV{payload: okStatement},
			nil,
			"https://acme.example/a/v1", "predicate type is not",
		},
		{
			"a verifying bundle signed at an expected pin passes",
			heldStore{bundles: one},
			attestorBV{payload: okStatement, pin: pin},
			[]string{pin},
			"", "",
		},
		{
			"a bundle signed at one of two expected pins passes",
			heldStore{bundles: one},
			attestorBV{payload: okStatement, pin: pin},
			[]string{pin, strings.Repeat("b", 40)},
			"", "",
		},
		{
			"a bundle signed at an unexpected pin refuses",
			heldStore{bundles: one},
			attestorBV{payload: okStatement, pin: "b"},
			[]string{pin},
			"", "not the declared pin",
		},
		{
			"a bundle carrying the wrong predicate refuses",
			heldStore{bundles: one},
			attestorBV{payload: okStatement},
			nil,
			"https://acme.example/other/v1", "predicate type is not",
		},
		{
			"a bundle carrying the required predicate passes",
			heldStore{bundles: one},
			attestorBV{payload: okStatement},
			nil,
			"https://acme.example/approval/v1", "",
		},
		{
			"an empty store refuses by name",
			heldStore{},
			attestorBV{payload: okStatement},
			nil, "", "holds no attestation",
		},
		{
			"a refused signature surfaces",
			heldStore{bundles: one},
			attestorBV{err: errors.New("cert not trusted")},
			nil, "", "cert not trusted",
		},
		{
			"a store read failure surfaces as such",
			heldStore{err: errors.New("store torn")},
			attestorBV{payload: okStatement},
			nil, "", "store read: store torn",
		},
		{
			"a verified payload that is not a statement refuses",
			heldStore{bundles: one},
			attestorBV{payload: "not json"},
			nil,
			"https://acme.example/approval/v1", "not a statement",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a := assert.NewStoreAttestor(tt.forge, tt.bv, "https://issuer.example")

			candidates := []assert.Candidate{{
				Identity: "https://github.com/acme/signer/.github/workflows/sign.yml@refs/heads/main",
			}}
			if len(tt.pins) > 0 {
				candidates = nil
				for _, p := range tt.pins {
					candidates = append(candidates, assert.Candidate{
						Identity: "https://github.com/acme/signer/.github/workflows/sign.yml@" + p, SignerPin: p,
					})
				}
			}

			err := a.Verify(t.Context(), "acme", "widget", "sha256:"+strings.Repeat("c", 64), candidates, tt.predicate)

			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("Verify = %v, want nil", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("Verify = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

// TestStoreAttestorWorkflow pins a published artifact's candidate
// (stele#402): it is proven through the separate workflow path under
// the attestor's own issuer, its anchors are refused before any proof
// when malformed, its predicate is still required, and a boundary that
// cannot prove one refuses rather than passing.
func TestStoreAttestorWorkflow(t *testing.T) {
	t.Parallel()

	const signer = "https://github.com/acme/signer/.github/workflows/sign.yml"

	one := []jsonx.Raw{jsonx.Raw(`{"bundle": 1}`)}
	published := assert.WorkflowCandidate{
		Workflow: signer, Owner: "acme", Ref: "refs/tags/v1.2.3", Runner: "github-hosted",
	}

	tests := []struct {
		name      string
		bv        func(asked *[]string) verify.BundleVerifier
		issuer    string
		edit      func(*assert.WorkflowCandidate)
		predicate string
		want      string // "" for verified
	}{
		{
			name: "a published artifact verifies under its workflow identity",
			bv: func(asked *[]string) verify.BundleVerifier {
				return workflowBV{payload: okStatement, asked: asked}
			},
			predicate: "https://acme.example/approval/v1",
		},
		{
			name: "its predicate is still required",
			bv: func(asked *[]string) verify.BundleVerifier {
				return workflowBV{payload: okStatement, asked: asked}
			},
			predicate: "https://acme.example/other/v1", want: "predicate type is not https://acme.example/other/v1",
		},
		{
			name: "a refused signature surfaces",
			bv: func(asked *[]string) verify.BundleVerifier {
				return workflowBV{err: errors.New("cert not trusted"), asked: asked}
			},
			want: "cert not trusted",
		},
		{
			name: "a ref that is not fully qualified refuses before any proof",
			bv: func(asked *[]string) verify.BundleVerifier {
				return workflowBV{payload: okStatement, asked: asked}
			},
			edit: func(c *assert.WorkflowCandidate) { c.Ref = "v1.2.3" },
			want: `trust: source ref "v1.2.3" is not a fully qualified ref`,
		},
		{
			name: "the attestor's issuer completes the identity",
			bv: func(asked *[]string) verify.BundleVerifier {
				return workflowBV{payload: okStatement, asked: asked}
			},
			issuer: "-", want: `trust: issuer "" is not an https URL`,
		},
		{
			name: "a boundary that cannot prove a published artifact refuses",
			bv:   func(*[]string) verify.BundleVerifier { return attestorBV{payload: okStatement} },
			want: "this verifier cannot prove an artifact another run signed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var asked []string

			issuer := "https://issuer.example"
			if tt.issuer == "-" {
				issuer = ""
			}

			candidate := published
			if tt.edit != nil {
				tt.edit(&candidate)
			}

			a := assert.NewStoreAttestor(heldStore{bundles: one}, tt.bv(&asked), issuer)

			err := a.Verify(t.Context(), "acme", "", "sha256:"+strings.Repeat("c", 64),
				[]assert.Candidate{{Workflow: &candidate}}, tt.predicate)

			switch {
			case tt.want == "" && err != nil:
				t.Fatalf("Verify = %v, want nil", err)
			case tt.want == "" && !reflect.DeepEqual(asked, []string{
				signer + "@* from https://github.com/acme at refs/tags/v1.2.3 on github-hosted",
			}):
				t.Fatalf("proven under %q", asked)
			case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
				t.Fatalf("Verify = %v, want the refusal %q", err, tt.want)
			}
		})
	}
}

// TestStoreAttestorWithoutCandidates: a subject with stored bundles
// but no candidate identity has nothing to verify against, and the
// refusal must name the empty store rather than pass by exhausting an
// empty loop.
func TestStoreAttestorWithoutCandidates(t *testing.T) {
	t.Parallel()

	a := assert.NewStoreAttestor(
		heldStore{bundles: []jsonx.Raw{jsonx.Raw(`{}`)}}, attestorBV{}, "https://token.example.com",
	)

	err := a.Verify(t.Context(), "acme", "widget", "sha256:"+strings.Repeat("c", 64), nil, "")
	if err == nil || err.Error() != "the store holds no attestation for this subject" {
		t.Fatalf("Verify = %v, want the empty store named", err)
	}
}

// okStatement is a statement carrying the predicate the rows require.
const okStatement = `{"predicateType": "https://acme.example/approval/v1"}`

// heldStore is a forge asked for its attestation store alone.
type heldStore struct {
	gh.Forge

	bundles []jsonx.Raw
	err     error
}

func (s heldStore) Attestations(context.Context, string, string, string) ([]jsonx.Raw, error) {
	return s.bundles, s.err
}

// attestorBV scripts the cryptographic boundary, asked for attestations
// alone.
type attestorBV struct {
	verify.BundleVerifier

	err     error
	payload string
	pin     string
}

func (b attestorBV) Attestation([]byte, trust.Identity, string) (*trust.Verified, error) {
	if b.err != nil {
		return nil, b.err
	}

	v := &trust.Verified{Payload: []byte(b.payload)}
	v.Extensions.BuildSignerDigest = b.pin

	return v, nil
}

// workflowBV scripts the published-artifact path beside the exact one,
// recording the identity it was asked under.
type workflowBV struct {
	attestorBV

	asked *[]string
}

func (b workflowBV) AttestationFromWorkflow(
	raw []byte, id *trust.WorkflowIdentity, hex string,
) (*trust.Verified, error) {
	*b.asked = append(*b.asked, id.String())

	return b.Attestation(raw, trust.Identity{}, hex)
}

// asked says what the store was asked for, and what the verifier
// was.
type asked struct {
	heldStore
	attestorBV

	store, digest *string
	id            *trust.Identity
}

func (a *asked) Attestations(_ context.Context, owner, repo, digest string) ([]jsonx.Raw, error) {
	*a.store, *a.digest = owner+"/"+repo, digest

	return []jsonx.Raw{jsonx.Raw(`{}`)}, nil
}

func (a *asked) Attestation(raw []byte, id trust.Identity, digest string) (*trust.Verified, error) {
	*a.id = id

	return a.attestorBV.Attestation(raw, id, digest)
}

// TestStoreAttestorAsksForTheSubject: the store is asked for the bare
// digest, and the proof is under the candidate's identity and the
// attestor's own issuer.
func TestStoreAttestorAsksForTheSubject(t *testing.T) {
	t.Parallel()

	var (
		store, digest string
		id            trust.Identity
	)

	a := &asked{store: &store, digest: &digest, id: &id}
	hex := strings.Repeat("c", 64)

	if err := assert.NewStoreAttestor(a, a, "https://issuer.example").Verify(
		t.Context(), "acme", "widget", "sha256:"+hex, []assert.Candidate{{Identity: "https://signer.example"}}, "",
	); err != nil {
		t.Fatalf("Verify = %v", err)
	}

	if want := (trust.Identity{SAN: "https://signer.example", Issuer: "https://issuer.example"}); store != "acme/widget" ||
		digest != hex || id != want {
		t.Errorf("asked %s for %s, and proved under %+v; want acme/widget, %s and %+v", store, digest, id, hex, want)
	}
}

// TestStoreAttestorTriesEveryPair: one bundle that verifies under one
// candidate is enough, wherever it stands, and where none does the last
// refusal is the one said.
func TestStoreAttestorTriesEveryPair(t *testing.T) {
	t.Parallel()

	two := heldStore{bundles: []jsonx.Raw{jsonx.Raw(`1`), jsonx.Raw(`2`)}}
	candidates := []assert.Candidate{{Identity: "a"}, {Identity: "b"}}

	for name, tt := range map[string]struct{ holds, want string }{
		"the last of them":                      {holds: "2 under b"},
		"one a later candidate would not prove": {holds: "2 under a"},
		"one a later bundle would not match":    {holds: "1 under b"},
		"none of them":                          {want: "not 2 under b"},
	} {
		err := assert.NewStoreAttestor(two, pairBV{holds: tt.holds}, "").Verify(
			t.Context(), "acme", "widget", "", candidates, "",
		)
		if got := fmt.Sprint(err); got != cmp.Or(tt.want, "<nil>") {
			t.Errorf("%s: Verify = %s, want %q", name, got, tt.want)
		}
	}
}

// pairBV accepts the one bundle under the one identity holds names.
type pairBV struct {
	verify.BundleVerifier

	holds string
}

func (b pairBV) Attestation(raw []byte, id trust.Identity, _ string) (*trust.Verified, error) {
	if pair := string(raw) + " under " + id.SAN; pair != b.holds {
		return nil, errors.New("not " + pair)
	}

	return &trust.Verified{}, nil
}
