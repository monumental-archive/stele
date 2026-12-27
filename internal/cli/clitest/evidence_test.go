package clitest_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/population"
	"github.com/monumental-archive/stele/internal/report"
	"github.com/monumental-archive/stele/internal/tbtest"
	"github.com/monumental-archive/stele/internal/verify"
)

// TestEvidenceSnapshotConforms: the corpus walk passes over the recorded
// organisation, and the release it judges is the one a rewrite made.
func TestEvidenceSnapshotConforms(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		rewrite func(files map[string]string)
		passes  bool
	}{
		"as recorded": {passes: true},
		"rewritten": {rewrite: func(files map[string]string) {
			files["snap/acme/widget/releases/v1.0.0/assets.json"] = `[]`
		}},
	} {
		snap := clitest.EvidenceSnapshot(t, tt.rewrite)

		doc, err := policyfile.Load([]byte(clitest.MustRead(t, snap.Policy)))
		if err != nil {
			t.Fatal(err)
		}

		forge := clitest.SnapshotAt(t, snap.Dir)

		pop, err := population.Resolve(t.Context(), population.Scope{Org: "acme"}, forge, nil)
		if err != nil {
			t.Fatal(err)
		}

		rep, err := assert.Evidence(t.Context(), doc.Assert(), pop, forge, nil, report.NewJournal(), nil, nil, t.Logf)
		if err != nil || rep.Passed() != tt.passes {
			t.Errorf("%s: the walk ended %+v, %v, want a pass: %v", name, rep, err, tt.passes)
		}
	}
}

// TestDeepSnapshotIsDerivable: a consumer who knows the release's name
// alone derives its pins and its subject from the recording.
func TestDeepSnapshotIsDerivable(t *testing.T) {
	t.Parallel()

	deep := clitest.DeepSnapshot(t, nil)

	doc, err := policyfile.Load([]byte(clitest.MustRead(t, deep.Policy)))
	if err != nil {
		t.Fatal(err)
	}

	trusted := doc.Verify().Trust

	roots, err := assert.NewPinRoots(
		clitest.NoPins{}, *trusted.Verdict.VerifierWorkflow, *trusted.Provenance.SignerWorkflow,
	)
	if err != nil {
		t.Fatal(err)
	}

	roots.Publish = doc.Evidence.Publish
	rel := assert.NewReleaseView(clitest.SnapshotAt(t, deep.Dir), "acme", "widget", "v1.0.0")

	pins, err := roots.Resolve(t.Context(), rel)
	if want := (verify.Pins{Signer: clitest.RecordedSigner, Machinery: clitest.RecordedMachinery}); err != nil ||
		pins != want {
		t.Errorf("the pins = %+v, %v, want %+v", pins, err, want)
	}

	in, err := doc.Evidence.DeriveRelease(t.Context(), rel, t.Logf)
	if want := []verify.Subject{{Name: "app.tar.gz", SHA256: clitest.RecordedSHA}}; err != nil ||
		!slices.Equal(in.Contents.Subjects, want) {
		t.Errorf("the release shipped %+v, %v, want %v", in, err, want)
	}

	if clitest.MustRead(t, deep.Root) != "{}" {
		t.Errorf("the trusted root holds %q", clitest.MustRead(t, deep.Root))
	}
}

// TestDeepSnapshotRefusesAPolicyThatDoesNotLoad: a rewrite that breaks
// the evidence section fails the test that made it.
func TestDeepSnapshotRefusesAPolicyThatDoesNotLoad(t *testing.T) {
	t.Parallel()

	got := tbtest.Refused(t, t.TempDir(), func(tb testing.TB) {
		tb.Helper()
		clitest.DeepSnapshot(tb, func(files map[string]string) {
			files["policy.json"] = `{"evidence": {"conjured": 1}}`
		})
	})
	if len(got.Said) != 1 || !strings.HasPrefix(got.Said[0], "the snapshot's policy does not load: ") ||
		got.Blamed != "" {
		t.Errorf("refused %+v, want the policy at the call", got)
	}
}

// TestNoPins: a tag nobody expected to be read is not answered for.
func TestNoPins(t *testing.T) {
	t.Parallel()

	got, err := clitest.NoPins{}.TagCommit(t.Context(), "acme", "widget", "v1")
	if got != "" || err == nil || err.Error() != "this test resolves no release pin" {
		t.Errorf("TagCommit = %q, %v", got, err)
	}
}
