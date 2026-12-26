package clitest_test

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/osv"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// ignores is a command that does nothing.
func ignores(context.Context, int, []string) error { return nil }

func TestScriptedStore(t *testing.T) {
	t.Parallel()

	got, err := clitest.ScriptedStore{}.Bundles(t.Context(), "acme/widget", "", verify.AbsenceMayPass)
	if err != nil || len(got) != 1 || got[0].URI != "https://store.example/a" || string(got[0].Bundle) != "{}" {
		t.Errorf("Bundles = %+v, %v, want the one empty bundle", got, err)
	}

	torn := errors.New("torn")
	refusing := clitest.ScriptedStore{Err: torn}
	if got, err := refusing.Bundles(t.Context(), "acme/widget", "", verify.AbsenceMayPass); !errors.Is(err, torn) ||
		got != nil {
		t.Errorf("Bundles = %+v, %v, want the scripted refusal", got, err)
	}
}

// TestScriptedBV: every bundle is proved, and carries the payload.
func TestScriptedBV(t *testing.T) {
	t.Parallel()

	bv := clitest.ScriptedBV{Payload: []byte("the statement")}

	att, err := bv.Attestation(nil, trust.Identity{}, "")
	if err != nil || string(att.Payload) != "the statement" ||
		att.Extensions.BuildSignerDigest != strings.Repeat("b", 40) {
		t.Fatalf("Attestation = %+v, %v", att, err)
	}

	if at, lerr := bv.LoggedAt(att); lerr == nil {
		t.Errorf("LoggedAt = %s, want no logged instant", at)
	}

	if blob, err := bv.Blob(nil, trust.Identity{}, ""); err != nil || blob == nil || blob.Payload != nil {
		t.Errorf("Blob = %+v, %v, want a proof with no payload", blob, err)
	}

	if peeked, err := bv.Peek(nil); err != nil || string(peeked) != "the statement" {
		t.Errorf("Peek = %q, %v", peeked, err)
	}
}

func TestScriptedOCI(t *testing.T) {
	t.Parallel()

	torn, lost := errors.New("torn"), errors.New("lost")
	labels := map[string]string{"rev": "abc"}
	reader := clitest.ScriptedOCI{
		IndexJSON: "{}", IndexErr: torn, Labels: labels, Resolved: "sha256:1", ResolveErr: lost,
	}

	if got, err := reader.Index(t.Context(), "", ""); string(got) != "{}" || !errors.Is(err, torn) {
		t.Errorf("Index = %q, %v", got, err)
	}

	if got, err := reader.Resolve(t.Context(), "", ""); got != "sha256:1" || !errors.Is(err, lost) {
		t.Errorf("Resolve = %q, %v", got, err)
	}

	if got, err := reader.ConfigLabels(t.Context(), "", ""); !maps.Equal(got, labels) || err != nil {
		t.Errorf("ConfigLabels = %v, %v", got, err)
	}
}

// TestInterruptingForge: the listing ends the run's context, and fails
// with why.
func TestInterruptingForge(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	forge := &clitest.InterruptingForge{Interrupt: cancel}
	if got, err := forge.ListRepos(ctx, "acme"); got != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("ListRepos = %v, %v, want the interrupt", got, err)
	}
}

// TestScriptedScanner: a command handed one is answered its report as the
// scanner's own reader reads it, one that does not read included.
func TestScriptedScanner(t *testing.T) {
	t.Parallel()

	e := clitest.NewEnv(t)
	clitest.WithScanner(e, clitest.ScriptedScanner{Report: `{"results": [{"packages": [{"package": {"name": "x"},` +
		` "vulnerabilities": [{"id": "CVE-1"}]}]}]}`})

	want := []osv.Finding{{Advisory: "CVE-1", Package: "x"}}
	if got, err := e.NewScanner().Scan(t.Context(), nil); err != nil || !slices.Equal(got.Findings, want) {
		t.Errorf("Scan = %+v, %v, want %+v", got, err, want)
	}

	if got, err := (clitest.ScriptedScanner{Report: "{"}).Scan(t.Context(), nil); err == nil || got != nil {
		t.Errorf("Scan of a report that does not read = %+v, %v, want a refusal", got, err)
	}
}
