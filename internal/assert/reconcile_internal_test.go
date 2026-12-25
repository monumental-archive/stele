// The reconciliation's own parts: how a verdict is written, what a
// workflow file's calls are, and what a refused read leaves behind.

package assert

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"

	"github.com/monumental-archive/stele/internal/gh"
)

// TestSignerVerdictSaysEachFailure: a condition fails once however many
// files failed it, and the line names each condition once.
func TestSignerVerdictSaysEachFailure(t *testing.T) {
	t.Parallel()

	v := &signerVerdict{index: 7, held: []string{"run R", "chain C"}}
	if got, want := v.line(), "reconciled CT index 7: run R; chain C"; got != want {
		t.Errorf("line = %q, want %q", got, want)
	}

	v.fail("foreign", "one")
	v.fail("chain", "two")
	v.fail("run", "three")
	v.fail("foreign", "four")

	want := []signerFailure{{"foreign", "one; four"}, {"chain", "two"}, {"run", "three"}}
	if !slices.Equal(v.failed, want) {
		t.Errorf("failed = %v, want %v", v.failed, want)
	}

	if got, want := v.line(), "NOT reconciled CT index 7 (foreign, chain, run)"; got != want {
		t.Errorf("line = %q, want %q", got, want)
	}
}

// TestRenderClaims: a finding carries every claim the certificate made
// and none it did not, and the subject alone when no claim was read.
func TestRenderClaims(t *testing.T) {
	t.Parallel()

	ext := certificate.Extensions{
		BuildConfigURI: "config", BuildSignerDigest: "digest", BuildSignerURI: "signer", Issuer: "issuer",
		RunInvocationURI: "run", SourceRepositoryDigest: "source", SourceRepositoryRef: "ref",
		SourceRepositoryURI: "repository",
	}

	for _, tc := range []struct {
		name  string
		match signerMatch
		want  string
	}{
		{
			name: "every claim", match: signerMatch{uri: "subject", ext: ext},
			want: "build_config_uri=config, build_signer_digest=digest, build_signer_uri=signer, issuer=issuer, " +
				"run_invocation_uri=run, san=subject, source_repository_digest=source, source_repository_ref=ref, " +
				"source_repository_uri=repository",
		},
		{
			name: "claims the certificate does not make", want: "issuer=issuer, san=subject",
			match: signerMatch{uri: "subject", ext: certificate.Extensions{Issuer: "issuer"}},
		},
		{
			name: "claims that could not be read", want: "san=subject",
			match: signerMatch{uri: "subject", ext: ext, unreadable: errors.New("torn")},
		},
		{name: "a certificate that could not be read", match: signerMatch{unreadable: errors.New("torn")}, want: "san="},
	} {
		if got := renderClaims(&tc.match); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestSignerRefs: every job's call on the signer and no other: not a
// job with steps, a call the grammar refuses, a local one, or a
// workflow whose name sorts before or after the signer's.
func TestSignerRefs(t *testing.T) {
	t.Parallel()

	const file = `on: push
jobs:
  steps: {runs-on: ubuntu-latest, steps: []}
  refless: {uses: acme/signer/.github/workflows/sign.yml}
  local: {uses: ./.github/workflows/sign.yml}
  before: {uses: acme/signer/.github/workflows/attest.yml@v0}
  one: {uses: acme/signer/.github/workflows/sign.yml@v1}
  after: {uses: acme/signer/.github/workflows/verify.yml@v2}
  two: {uses: acme/signer/.github/workflows/sign.yml@v3}
`

	refs, err := signerRefs([]byte(file), &signer{workflow: "acme/signer/.github/workflows/sign.yml"})
	if want := []string{"v1", "v3"}; err != nil || !slices.Equal(refs, want) {
		t.Errorf("signerRefs = %v, %v, want %v", refs, err, want)
	}
}

// TestRunID: every number a run id can be, and none past it.
func TestRunID(t *testing.T) {
	t.Parallel()

	if id, ok := runID("18446744073709551615"); !ok || id != math.MaxUint64 {
		t.Errorf("runID(MaxUint64) = %d, %v", id, ok)
	}

	if _, ok := runID("18446744073709551616"); ok {
		t.Error("runID read a number past 64 bits")
	}
}

// refusingForge refuses every read beside the answer it would have
// been, and counts them.
type refusingForge struct {
	SignerForge

	asked int
}

var errRefused = errors.New("refused")

func (f *refusingForge) WorkflowRun(context.Context, string, string, uint64) (*gh.WorkflowRun, bool, error) {
	f.asked++

	return &gh.WorkflowRun{}, true, errRefused
}

func (f *refusingForge) OnDefaultBranch(context.Context, string, string, string) (bool, error) {
	f.asked++

	return true, errRefused
}

// TestReconcilerRemembersRefusals: a run or a branch question the forge
// refused is asked once, refused the same way twice, and answers
// nothing beside the refusal.
func TestReconcilerRemembersRefusals(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		read func(r *reconciler) (bool, error)
		want string
	}{
		{
			name: "a run",
			read: func(r *reconciler) (bool, error) {
				_, found, err := r.readRun(t.Context(), &signerVerdict{}, &signerMatch{ext: certificate.Extensions{
					RunInvocationURI: "https://forge.example/acme/widget/actions/runs/42",
				}})

				return found, err
			},
			want: "reading run 42 in acme/widget: refused",
		},
		{
			name: "a branch",
			read: func(r *reconciler) (bool, error) { return r.onDefaultBranch(t.Context(), "acme", "widget", "c0") },
			want: "asking whether acme/widget@c0 is on its default branch: refused",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := &refusingForge{}
			r := &reconciler{
				server: "https://forge.example", forge: f, members: map[string]bool{"acme/widget": true},
				runs: answers[runQuestion, runRead]{}, branches: answers[string, bool]{},
			}

			for range 2 {
				if answered, err := tc.read(r); answered || !errors.Is(err, errRefused) || err.Error() != tc.want {
					t.Errorf("read = %v, %v, want no answer and %q", answered, err, tc.want)
				}
			}

			if f.asked != 1 {
				t.Errorf("the forge was asked %d times, want once", f.asked)
			}
		})
	}
}
