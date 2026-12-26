// An attestation the forge serves by address (stele#763): the listing
// states `"bundle": null` and a signed link on another host, and the
// bundle there is a snappy block. Read as the entry's bundle, the null
// was an attestation nobody could open, and a repository whose
// provenance exists measured as one that has none.

package gh_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/snappy"

	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/jsonx"
)

const (
	linkedDir  = "testdata/store-by-link"
	storePath  = "/repos/acme/widget/attestations/sha256:" + attestedDigest
	linkSecret = "sig=a-signature"
	linkPath   = "/signed-link"
	bodyBound  = 64 << 20
)

func mustReadFile(tb testing.TB, name string) []byte {
	tb.Helper()

	b, err := os.ReadFile(name)
	if err != nil {
		tb.Fatal(err)
	}

	return b
}

// linkedStore is a forge whose listing holds one entry, and the host
// the entry's address is on. entry is written with ADDRESS where the
// address goes, and answer serves it.
func linkedStore(t *testing.T, entry string, answer http.HandlerFunc) *gh.Client {
	t.Helper()

	var srv *httptest.Server

	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == linkPath {
			answer(w, r)

			return
		}

		listing := `{"attestations": [` + entry + `]}`
		writeBody(w, []byte(strings.ReplaceAll(listing, "ADDRESS", srv.URL+linkPath+"?"+linkSecret)))
	}))
	t.Cleanup(srv.Close)

	return &gh.Client{Base: srv.URL, Token: "tok", HTTP: srv.Client(), Sleep: noWait, Attempts: 1}
}

// linked is linkedStore for an entry the forge serves by address.
func linked(answer http.HandlerFunc) func(t *testing.T) *gh.Client {
	return func(t *testing.T) *gh.Client {
		t.Helper()

		return linkedStore(t, `{"bundle": null, "bundle_url": "ADDRESS"}`, answer)
	}
}

// unasked fails the test if the address is requested.
func unasked(t *testing.T) http.HandlerFunc {
	t.Helper()

	return func(http.ResponseWriter, *http.Request) { t.Error("the address was requested") }
}

func TestAttestationPagesReadsABundleByItsLink(t *testing.T) {
	t.Parallel()

	bodies := http.FileServer(http.Dir(linkedDir))
	listing := mustReadFile(t, linkedDir+"/listing.json")

	var srv *httptest.Server

	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == storePath {
			if got := r.Header.Get("Authorization"); got != "Bearer tok" {
				t.Errorf("the listing was asked with Authorization %q, want the credential", got)
			}

			writeBody(w, bytes.ReplaceAll(listing, []byte(`"bundle_url": "`), []byte(`"bundle_url": "`+srv.URL)))

			return
		}

		for _, name := range []string{"Authorization", "Accept", "X-Github-Api-Version"} {
			if got := r.Header.Values(name); got != nil {
				t.Errorf("the address was asked with %s %q", name, got)
			}
		}

		bodies.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	c := &gh.Client{Base: srv.URL, Token: "tok", HTTP: srv.Client(), Sleep: noWait}

	got, found, err := c.AttestationPages(t.Context(), storePath)
	if err != nil || !found || len(got) != 4 {
		t.Fatalf("AttestationPages = %d bundle(s), %t, %v, want the four listed", len(got), found, err)
	}

	for i, a := range got {
		bundle, err := jsonx.DecodeForeign[struct {
			MediaType string `json:"mediaType"`
		}](a.Bundle)
		if err != nil || bundle.MediaType != "application/vnd.dev.sigstore.bundle.v0.3+json" {
			t.Errorf("bundle %d = %+v, %v, want a Sigstore bundle", i+1, bundle, err)
		}

		want, err := snappy.Decode(nil, mustReadFile(t, linkedDir+"/bundle-"+strconv.Itoa(i+1)+".snappy.bin"))
		if err != nil || !bytes.Equal(a.Bundle, want) {
			t.Errorf("bundle %d is not the one its own address served (%v)", i+1, err)
		}

		if a.Page != srv.URL+storePath+"?per_page=100" {
			t.Errorf("bundle %d cites %s, want the listing page", i+1, a.Page)
		}
	}
}

// An entry with both is read from the listing alone.
func TestAttestationPagesPrefersTheInlineBundle(t *testing.T) {
	t.Parallel()

	c := linkedStore(t, `{"bundle": {"id": "inline"}, "bundle_url": "ADDRESS"}`, unasked(t))

	got, found, err := c.AttestationPages(t.Context(), storePath)
	if err != nil || !found || len(got) != 1 || string(got[0].Bundle) != `{"id": "inline"}` {
		t.Errorf("AttestationPages = %v, %t, %v, want the inline bundle", got, found, err)
	}
}

// An address that fails is asked for again through a new listing, after
// the wait its host named or the ladder's own, and what is read then is
// the address the new listing states.
func TestAttestationPagesReadsTheListingAgainForAFreshLink(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		status     int
		retryAfter string
		wait       time.Duration
	}{
		{http.StatusServiceUnavailable, "", 3 * time.Second},
		{http.StatusServiceUnavailable, "7", 7 * time.Second},
		{http.StatusForbidden, "", 3 * time.Second},
	} {
		t.Run(strconv.Itoa(tc.status)+" "+tc.retryAfter, func(t *testing.T) {
			t.Parallel()

			var (
				srv   *httptest.Server
				mu    sync.Mutex
				asked []string
				waits []time.Duration
			)

			srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()

				asked = append(asked, r.URL.Path)

				switch r.URL.Path {
				case storePath:
					link := srv.URL + "/link-" + strconv.Itoa(len(asked))
					writeBody(w, []byte(`{"attestations": [{"bundle": null, "bundle_url": "`+link+`"}]}`))
				case "/link-1":
					w.Header().Set("Retry-After", tc.retryAfter)
					w.WriteHeader(tc.status)
				default:
					writeBody(w, snappy.Encode(nil, []byte(`{"a": 1}`)))
				}
			}))
			t.Cleanup(srv.Close)

			c := &gh.Client{Base: srv.URL, HTTP: srv.Client(), Attempts: 3}
			c.Sleep = func(_ context.Context, d time.Duration) error {
				waits = append(waits, d)

				return nil
			}

			got, found, err := c.AttestationPages(t.Context(), storePath)
			if err != nil || !found || len(got) != 1 || string(got[0].Bundle) != `{"a": 1}` {
				t.Errorf("AttestationPages = %v, %t, %v, want the bundle at the second link", got, found, err)
			}

			if want := []string{storePath, "/link-1", storePath, "/link-3"}; !slices.Equal(asked, want) {
				t.Errorf("asked %v, want %v", asked, want)
			}

			if !slices.Equal(waits, []time.Duration{tc.wait}) {
				t.Errorf("waits = %v, want %v", waits, tc.wait)
			}
		})
	}
}

// byLink is a listing whose one entry is served by address.
const byLink = `{"attestations": [{"bundle": null, "bundle_url": "https://bundles.example/1?sig=x"}]}`

// answeringTheLink is a client of a forge that answers with listing and
// of an address's host that answers with the rest, over no network. The
// credential goes to the first and never to the second.
func answeringTheLink(listing string, status int, header http.Header, body io.ReadCloser) *gh.Client {
	return &gh.Client{
		Base: "https://forge.example", Token: "tok", Sleep: noWait, Attempts: 1,
		HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) *http.Response {
			if r.Header.Get("Authorization") == "Bearer tok" {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(listing)), Request: r}
			}

			return &http.Response{StatusCode: status, Header: header, Body: body, Request: r}
		})},
	}
}

// TestBundleAddressesAreReadToTheBoundAndClosed holds the address's
// host to what TestResponsesAreReadToTheBoundAndClosed holds the others.
func TestBundleAddressesAreReadToTheBoundAndClosed(t *testing.T) {
	t.Parallel()

	served := &watchedBody{Reader: bytes.NewReader(snappy.Encode(nil, []byte(`{"a": 1}`)))}

	got, _, err := answeringTheLink(byLink, http.StatusOK, nil, served).AttestationPages(t.Context(), storePath)
	if err != nil || len(got) != 1 || string(got[0].Bundle) != `{"a": 1}` {
		t.Errorf("AttestationPages = %v, %v, want the bundle served", got, err)
	}

	if !served.closed {
		t.Error("the bundle's body was left open")
	}

	longer := &zeros{}

	_, _, err = answeringTheLink(byLink, http.StatusOK, nil, io.NopCloser(longer)).
		AttestationPages(t.Context(), storePath)
	if err == nil || longer.read != bodyBound+1 {
		t.Errorf("read %d bytes of an endless body, %v, want a refusal after %d", longer.read, err, bodyBound+1)
	}
}

// FuzzAttestationPagesByLink varies what the two hosts state: the
// listing, and the status, the wait and the body at an address. An
// answer holds one bundle for each entry, the listing's own or the one
// the address served, and no status there reads as the credential's
// refusal.
func FuzzAttestationPagesByLink(f *testing.F) {
	f.Add([]byte(byLink), http.StatusOK, "", []byte(`{"mediaType": "a"}`), true)
	f.Add([]byte(byLink), http.StatusOK, "", []byte(`{"mediaType": "a"}`), false)
	f.Add([]byte(byLink), http.StatusForbidden, "60", []byte{}, false)
	f.Add([]byte(byLink), http.StatusBadGateway, "60", []byte{}, false)
	f.Add([]byte(`{"attestations": [{"bundle": {"a": 1}, "bundle_url": "https://bundles.example/1"}, {}]}`),
		http.StatusOK, "", []byte{}, true)
	f.Add([]byte(`{"attestations": [{"bundle_url": "http://bundles.example/1"}]}`), http.StatusOK, "", []byte{}, true)

	f.Fuzz(func(t *testing.T, listing []byte, status int, retryAfter string, body []byte, encoded bool) {
		served := body
		if encoded {
			served = snappy.Encode(nil, body)
		}

		c := answeringTheLink(
			string(listing), status, http.Header{"Retry-After": {retryAfter}}, io.NopCloser(bytes.NewReader(served)),
		)

		got, _, err := c.AttestationPages(t.Context(), storePath)
		if err != nil {
			if got != nil || strings.Contains(err.Error(), gh.ErrForbidden.Error()) {
				t.Fatalf("AttestationPages = %v, %v", got, err)
			}

			return
		}

		entries, err := jsonx.DecodeForeign[struct {
			Attestations []map[string]jsonx.Raw `json:"attestations"`
		}](listing)
		if err != nil || len(got) != len(entries.Attestations) {
			t.Fatalf("%d bundle(s) from %s (%v)", len(got), listing, err)
		}

		for i, entry := range entries.Attestations {
			inline, stated := entry["bundle"]
			if stated && string(inline) != "null" {
				if !bytes.Equal(got[i].Bundle, inline) {
					t.Errorf("entry %d = %s, want its inline bundle %s", i, got[i].Bundle, inline)
				}
			} else if status != http.StatusOK || encoded && !bytes.Equal(got[i].Bundle, body) {
				t.Errorf("entry %d = %q from HTTP %d, want the bundle served, %q", i, got[i].Bundle, status, body)
			}
		}
	})
}
