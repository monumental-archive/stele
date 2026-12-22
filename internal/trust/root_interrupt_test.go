package trust_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/monumental-archive/stele/internal/trust"
)

// TestInterruptEndsTheTUFFetch: the library's client takes no context,
// so the run stops waiting for it rather than stopping it.
func TestInterruptEndsTheTUFFetch(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // the client's cache

	ctx, cancel := context.WithCancel(t.Context())

	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	}))
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})

	_, err := trust.ResolveRoot(ctx, trust.RootPlan{Origin: trust.OriginTUF, Mirror: srv.URL})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ResolveRoot = %v, want the context's error", err)
	}
}
