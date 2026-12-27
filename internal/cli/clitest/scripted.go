package clitest

import (
	"context"
	"fmt"
	"time"

	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"

	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/osv"
	"github.com/monumental-archive/stele/internal/trust"
	"github.com/monumental-archive/stele/internal/verify"
)

// ScriptedStore serves one empty bundle for every digest, or refuses
// with Err.
type ScriptedStore struct{ Err error }

// Bundles implements verify.Store.
func (s ScriptedStore) Bundles(context.Context, string, string, verify.Absence) ([]verify.StoredBundle, error) {
	if s.Err != nil {
		return nil, s.Err
	}

	return []verify.StoredBundle{{URI: "https://store.example/a", Bundle: []byte(`{}`)}}, nil
}

// ScriptedBV proves every bundle, and says each carries Payload: a
// command only routes, and judging payloads is the engine's
// table-tested job.
type ScriptedBV struct{ Payload []byte }

// Attestation implements verify.BundleVerifier.
func (s ScriptedBV) Attestation([]byte, trust.Identity, string) (*trust.Verified, error) {
	return &trust.Verified{
		Payload:    s.Payload,
		Extensions: certificate.Extensions{BuildSignerDigest: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
	}, nil
}

// LoggedAt reads the verification's own observations; this fake
// scripts none, so a dated rule finds no logged instant.
func (ScriptedBV) LoggedAt(v *trust.Verified) (time.Time, error) { return v.LoggedAt() }

// Blob implements verify.BundleVerifier.
func (ScriptedBV) Blob([]byte, trust.Identity, string) (*trust.Verified, error) {
	return &trust.Verified{}, nil
}

// Peek implements verify.BundleVerifier.
func (s ScriptedBV) Peek([]byte) ([]byte, error) { return s.Payload, nil }

// ScriptedOCI serves one index, one digest and one label map for every
// read, or refuses the read its error is set for.
type ScriptedOCI struct {
	IndexJSON  string
	IndexErr   error
	Labels     map[string]string
	Resolved   string
	ResolveErr error
}

// Resolve implements oci.Reader.
func (s ScriptedOCI) Resolve(context.Context, string, string) (string, error) {
	return s.Resolved, s.ResolveErr
}

// Index implements oci.Reader.
func (s ScriptedOCI) Index(context.Context, string, string) ([]byte, error) {
	return []byte(s.IndexJSON), s.IndexErr
}

// ConfigLabels implements oci.Reader.
func (s ScriptedOCI) ConfigLabels(context.Context, string, string) (map[string]string, error) {
	return s.Labels, nil
}

// ScriptedScanner answers every scan with what the scanner's reader makes
// of the report it printed.
type ScriptedScanner struct{ Report string }

// Scan implements osv.Scanner.
func (s ScriptedScanner) Scan(context.Context, []byte) (*osv.Report, error) {
	return osv.ReadReport([]byte(s.Report))
}

// WithScanner hands a command a scripted advisory scanner.
func WithScanner(e *command.Env, s osv.Scanner) { e.NewScanner = func() osv.Scanner { return s } }

// InterruptingForge is a forge the run is interrupted while listing, and
// asked nothing else.
type InterruptingForge struct {
	gh.Forge

	Interrupt context.CancelFunc
}

// ListRepos implements gh.RepoLister.
func (f *InterruptingForge) ListRepos(ctx context.Context, _ string) ([]gh.Repo, error) {
	f.Interrupt()

	return nil, fmt.Errorf("listing: %w", ctx.Err())
}
