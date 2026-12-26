// What a release's assets are known by before any is downloaded: what
// the forge states of each, its first bytes, and the digest of bytes
// that are never held.

package gh_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/monumental-archive/stele/internal/gh"
)

// TestReleaseAssetsCarriesSizeAndDigest: over the recorded answers
// (testdata/release-assets/SOURCE.md), each asset carries the size and
// the digest the forge states, and says so where it states none.
func TestReleaseAssetsCarriesSizeAndDigest(t *testing.T) {
	t.Parallel()

	bodies := map[string]string{}

	for tag, file := range map[string]string{"v1.0.0": "cli-v2.108.0.json", "v0.9.0": "cli-v2.40.0.json"} {
		body, err := os.ReadFile(filepath.Join("testdata", "release-assets", file))
		if err != nil {
			t.Fatal(err)
		}

		bodies[tag] = string(body)
	}

	client := releaseServer(t, bodies, nil)

	stated, err := client.ReleaseAssets(t.Context(), "acme", "widget", "v1.0.0")
	if err != nil || len(stated) != 22 {
		t.Fatalf("ReleaseAssets = %d asset(s), %v, want 22", len(stated), err)
	}

	for _, a := range stated {
		if a.Size <= 0 || len(a.SHA256) != 64 || strings.Trim(a.SHA256, "0123456789abcdef") != "" {
			t.Errorf("%+v, want a size and a digest", a)
		}
	}

	first := gh.ReleaseAsset{
		Name: "gh_2.108.0_checksums.txt",
		URL:  "https://github.com/cli/cli/releases/download/v2.108.0/gh_2.108.0_checksums.txt",
		Size: 1971, SHA256: "4fd0bf8b248d6a2c9f8a2701af24241e577d0995c5bba6cdcc2e4cf81ed13cac",
	}
	if stated[0] != first {
		t.Errorf("the first asset = %+v, want %+v", stated[0], first)
	}

	unstated, err := client.ReleaseAssets(t.Context(), "acme", "widget", "v0.9.0")
	if err != nil || len(unstated) != 20 {
		t.Fatalf("ReleaseAssets = %d asset(s), %v, want 20", len(unstated), err)
	}

	want := gh.ReleaseAsset{
		Name: "gh_2.40.0_checksums.txt", Size: 1760,
		URL: "https://github.com/cli/cli/releases/download/v2.40.0/gh_2.40.0_checksums.txt",
	}
	if unstated[0] != want {
		t.Errorf("an asset with no digest stated = %+v, want %+v", unstated[0], want)
	}
}

// TestReleaseAssetsStatements: a digest that is no sha256 is one the
// forge does not state, and a listing that does not say how long an
// asset is refuses by the asset's name, on both reads of a release.
func TestReleaseAssetsStatements(t *testing.T) {
	t.Parallel()

	client := releaseServer(t, map[string]string{
		"v1.0.0": `{"assets": [{"name": "a", "size": 0, "digest": "sha512:` + testHex + `"},
		  {"name": "b", "size": 1, "digest": "sha256:` + testHex + `0"}, {"name": "c", "size": 2}]}`,
		"v1.1.0": `{"assets": [{"name": "a", "size": 1}, {"name": "b"}]}`,
	}, nil)

	got, err := client.ReleaseAssets(t.Context(), "acme", "widget", "v1.0.0")
	if err != nil || len(got) != 3 || got[0].SHA256 != "" || got[1].SHA256 != "" || got[2].Size != 2 {
		t.Errorf("ReleaseAssets = %+v, %v, want three with no digest", got, err)
	}

	const want = `gh: release acme/widget@v1.1.0: the forge states no size for asset "b"`

	if got, err := client.ReleaseAssets(t.Context(), "acme", "widget", "v1.1.0"); got != nil || err == nil ||
		err.Error() != want {
		t.Errorf("ReleaseAssets = %v, %v, want %q", got, err, want)
	}

	if got, found, err := client.ReleaseByTag(t.Context(), "acme", "widget", "v1.1.0"); got != nil || found ||
		err == nil || err.Error() != want {
		t.Errorf("ReleaseByTag = %v, %v, %v, want %q", got, found, err, want)
	}
}

// TestAssetHeadAsksForARange: the request names the bytes it wants. A
// host that honours it has answered, one that does not is read no
// further, and one that has no bytes to give a range of has said so.
func TestAssetHeadAsksForARange(t *testing.T) {
	t.Parallel()

	whole := strings.Repeat("x", 600)

	for _, tt := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{name: "a host that serves the range", status: http.StatusPartialContent, body: whole[:512], want: whole[:512]},
		{name: "a shorter asset", status: http.StatusPartialContent, body: "abc", want: "abc"},
		{name: "a host that ignores the range", status: http.StatusOK, body: whole, want: whole[:512]},
		{name: "an asset with no bytes", status: http.StatusRequestedRangeNotSatisfiable, body: "no such range"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var asked []string

			body := &watchedBody{Reader: strings.NewReader(tt.body)}
			c := &gh.Client{Sleep: noWait, HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) *http.Response {
				asked = r.Header.Values("Range")

				return &http.Response{StatusCode: tt.status, Header: http.Header{}, Body: body, Request: r}
			})}}

			got, err := c.AssetHead(t.Context(), "acme", "widget", "v1.0.0", "app.bin", 512)
			if err != nil || string(got) != tt.want {
				t.Errorf("AssetHead = %d byte(s), %v, want %d", len(got), err, len(tt.want))
			}

			if len(asked) != 1 || asked[0] != "bytes=0-511" {
				t.Errorf("Range = %q, want bytes=0-511", asked)
			}

			if !body.closed {
				t.Error("the answer's body was left open")
			}
		})
	}
}

// TestAnAssetIsReadWhole: a read of the whole asset asks for no range,
// and takes part of one for no answer.
func TestAnAssetIsReadWhole(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusOK, http.StatusPartialContent, http.StatusRequestedRangeNotSatisfiable} {
		var asked []string

		c := &gh.Client{Sleep: noWait, HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) *http.Response {
			asked = r.Header.Values("Range")

			return &http.Response{
				StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("abc")), Request: r,
			}
		})}}

		got, err := c.Asset(t.Context(), "acme", "widget", "v1.0.0", "app.bin")
		if whole := status == http.StatusOK; (err == nil) != whole || (string(got) == "abc") != whole {
			t.Errorf("Asset over HTTP %d = %q, %v, want an answer: %v", status, got, err, whole)
		}

		if len(asked) != 0 {
			t.Errorf("Asset asked for the range %q", asked)
		}
	}
}

// TestAssetHeadStatuses: the statuses either side of the two that answer
// a range are refusals, and so is no answer at all.
func TestAssetHeadStatuses(t *testing.T) {
	t.Parallel()

	for _, status := range []int{
		http.StatusSwitchingProtocols, http.StatusResetContent, http.StatusMultiStatus,
		http.StatusUnsupportedMediaType, http.StatusExpectationFailed, http.StatusInternalServerError,
	} {
		c := answering(status, io.NopCloser(strings.NewReader("abc")))

		got, err := c.AssetHead(t.Context(), "acme", "widget", "v1.0.0", "app.bin", 2)
		if got != nil || err == nil || !strings.Contains(err.Error(), fmt.Sprintf(": HTTP %d", status)) {
			t.Errorf("AssetHead over HTTP %d = %q, %v, want the status refused", status, got, err)
		}
	}
}

// TestAssetSHA256: the digest is of the bytes served, and a body of
// another length than the listing states has none.
func TestAssetSHA256(t *testing.T) {
	t.Parallel()

	const (
		sum  = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
		read = "gh: asset /acme/widget/releases/download/v1.0.0/app.bin: read: "
	)

	torn := errors.New("unexpected EOF")

	for _, tt := range []struct {
		name string
		body io.Reader
		size int64
		want string
		// refusal is the whole of the error.
		refusal string
	}{
		{name: "the bytes the listing states", body: strings.NewReader("abc"), size: 3, want: sum},
		{
			name: "a shorter body", body: strings.NewReader("abc"), size: 4,
			refusal: read + "3 byte(s) arrived where the listing states 4",
		},
		{
			name: "a longer body", body: strings.NewReader("abcd"), size: 3,
			refusal: read + "4 byte(s) arrived where the listing states 3",
		},
		{
			name: "a body that tore", body: io.MultiReader(strings.NewReader("ab"), tornReader{torn}), size: 3,
			refusal: read + "unexpected EOF",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			asset := gh.ReleaseAsset{Name: "app.bin", Size: tt.size}

			got, err := answering(http.StatusOK, io.NopCloser(tt.body)).
				AssetSHA256(t.Context(), "acme", "widget", "v1.0.0", asset)
			if got != tt.want || (err == nil) != (tt.refusal == "") || err != nil && err.Error() != tt.refusal {
				t.Errorf("AssetSHA256 = %q, %v, want %q, %q", got, err, tt.want, tt.refusal)
			}
		})
	}
}

// TestAssetSHA256ReadsNoFurtherThanItMust: a host cannot hold the run on
// a body that never ends.
func TestAssetSHA256ReadsNoFurtherThanItMust(t *testing.T) {
	t.Parallel()

	endless := &zeros{}

	_, err := answering(http.StatusOK, io.NopCloser(endless)).
		AssetSHA256(t.Context(), "acme", "widget", "v1.0.0", gh.ReleaseAsset{Name: "app.bin", Size: 3})
	if err == nil || endless.read != 4 {
		t.Errorf("AssetSHA256 read %d byte(s) of an endless body (%v), want 4 and a refusal", endless.read, err)
	}
}

// tornReader fails with its error.
type tornReader struct{ err error }

func (r tornReader) Read([]byte) (int, error) { return 0, r.err }

// TestAStreamIsGivenTimeForItsSize: one call's time bounds a document,
// and a body known to be long is given a second more for each MiB. A
// client with no limit is given none, however long the body.
func TestAStreamIsGivenTimeForItsSize(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		own  time.Duration
		size int64
		// want is the time the request was given, and zero for no limit.
		want time.Duration
	}{
		{name: "an empty body", own: time.Minute, want: time.Minute},
		{name: "a body short of a MiB", own: time.Minute, size: 1<<20 - 1, want: time.Minute},
		{name: "a body of one MiB", own: time.Minute, size: 1 << 20, want: 61 * time.Second},
		{name: "a body of a GiB", own: time.Minute, size: 1 << 30, want: 1084 * time.Second},
		{name: "a body of a GiB and no limit", size: 1 << 30},
		{name: "a limit below none, which is none", own: -1, size: 1 << 20},
		{name: "the shortest limit there is", own: 1, size: 1 << 20, want: time.Second + 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				var given time.Duration

				c := &gh.Client{Sleep: noWait, HTTP: &http.Client{
					Timeout: tt.own,
					Transport: roundTrip(func(r *http.Request) *http.Response {
						if deadline, limited := r.Context().Deadline(); limited {
							given = time.Until(deadline)
						}

						return &http.Response{
							StatusCode: http.StatusNotFound, Header: http.Header{}, Body: http.NoBody, Request: r,
						}
					}),
				}}

				_, err := c.AssetSHA256(t.Context(), "acme", "widget", "v1.0.0", gh.ReleaseAsset{Name: "app.bin", Size: tt.size})
				if err == nil || given != tt.want || c.HTTP.Timeout != tt.own {
					t.Errorf("given %v (%v), want %v and the client's own time kept", given, err, tt.want)
				}
			})
		})
	}
}
