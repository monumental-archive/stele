package oci_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/oci"
)

// TestInterruptEndsEveryRead: a registry that never answers holds no
// read past the context.
func TestInterruptEndsEveryRead(t *testing.T) {
	t.Parallel()

	digest := "sha256:" + strings.Repeat("a", 64)

	for name, read := range map[string]func(ctx context.Context, image string) error{
		"Resolve": func(ctx context.Context, image string) error {
			_, err := oci.Client{}.Resolve(ctx, image, "v1")

			return err
		},
		"Index": func(ctx context.Context, image string) error {
			_, err := oci.Client{}.Index(ctx, image, digest)

			return err
		},
		"ConfigLabels": func(ctx context.Context, image string) error {
			_, err := oci.Client{}.ConfigLabels(ctx, image, digest)

			return err
		},
		"Statements": func(ctx context.Context, image string) error {
			_, err := oci.Client{}.Statements(ctx, image, digest, "https://slsa.dev/provenance/v1")

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())

			srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				cancel()
				<-r.Context().Done()
			}))
			t.Cleanup(srv.Close)

			err := read(ctx, strings.TrimPrefix(srv.URL, "http://")+"/acme/widget")
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("the read ended with %v, want the context's error", err)
			}
		})
	}
}
