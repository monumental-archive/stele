// What each read makes of the answer it was given: the neighbours of a
// value it looks for, the refusals it words, and the response it holds
// open while it reads.

package gh_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/workflow"
)

// TestRefusalsNameWhatWasRead: an answer of the wrong shape is refused
// in the words of the read that met it.
func TestRefusalsNameWhatWasRead(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		// body is what the forge answers; "" is a 404.
		body string
		want string
	}{
		{"ListRepos", `[1]`, "gh: repos of acme: jsonx: decode: "},
		{"ReleaseTags", `[1]`, "gh: releases of acme/widget: jsonx: decode: "},
		{"PackageVersionDigest", `[1]`, "gh: package versions of acme/widget: jsonx: decode: "},
		{"Workflows", `[1]`, "gh: workflows of acme/widget: jsonx: decode: "},
		{"FailedRuns", `[1]`, "gh: runs of acme/widget@v1.0.0: jsonx: decode: "},
		{"ReleaseAssets", `[1]`, "gh: release acme/widget@v1.0.0: jsonx: decode: "},
		// A listing is decoded whole, so one release's bad date refuses it.
		{"ReleaseTags", `[{"tag_name": "v1.0.0", "published_at": "x"}]`, "gh: releases of acme/widget: jsonx: decode: "},
		{"ListRepos", "", "gh: /orgs/acme/repos: not found"},
		{"ReleaseAssets", "", "gh: release acme/widget@v1.0.0: not found"},
	} {
		t.Run(tc.name+" of "+tc.body, func(t *testing.T) {
			t.Parallel()

			status := http.StatusOK
			if tc.body == "" {
				status = http.StatusNotFound
			}

			reads := everyRead()
			met := reads[slices.IndexFunc(reads, func(r read) bool { return r.name == tc.name })]

			answered, err := met.call(t.Context(), everyPath(t, status, tc.body))
			if answered || err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("%s = %v, %v, want a refusal opening %q", tc.name, answered, err, tc.want)
			}
		})
	}
}

// TestReleaseDate: the moment the forge states, and each way it can
// state none.
func TestReleaseDate(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   time.Time
		// refuses opens the refusal; "" is a date.
		refuses string
	}{
		{
			name: "a published release", status: http.StatusOK, body: `{"published_at": "2026-08-01T12:30:00Z"}`,
			want: time.Date(2026, time.August, 1, 12, 30, 0, 0, time.UTC),
		},
		{
			name: "no release", status: http.StatusNotFound,
			refuses: "gh: release acme/widget@v1.0.0: not found",
		},
		{
			name: "no date", status: http.StatusOK, body: `{}`,
			refuses: "gh: release acme/widget@v1.0.0 carries no publication date",
		},
		{
			name: "a null date", status: http.StatusOK, body: `{"published_at": null}`,
			refuses: "gh: release acme/widget@v1.0.0 carries no publication date",
		},
		{
			name: "a date that is not one", status: http.StatusOK, body: `{"published_at": "last Tuesday"}`,
			refuses: "gh: release acme/widget@v1.0.0: jsonx: decode: ",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := everyPath(t, tc.status, tc.body).ReleaseDate(t.Context(), "acme", "widget", "v1.0.0")
			if !got.Equal(tc.want) {
				t.Errorf("ReleaseDate = %v, want %v", got, tc.want)
			}

			if tc.refuses == "" {
				if err != nil {
					t.Fatal(err)
				}

				return
			}

			if err == nil || !strings.HasPrefix(err.Error(), tc.refuses) {
				t.Errorf("err = %v, want a refusal opening %q", err, tc.refuses)
			}
		})
	}
}

// TestReleaseTagsReadsADateThatIsNotThere: a draft has no publication
// date, and the releases beside it are still listed.
func TestReleaseTagsReadsADateThatIsNotThere(t *testing.T) {
	t.Parallel()

	c := everyPath(t, http.StatusOK, `[{"tag_name": "v2.0.0", "draft": true, "published_at": null},
	  {"tag_name": "v1.1.0", "published_at": null}, {"tag_name": "v1.0.0", "published_at": "2026-08-01T12:30:00Z"}]`)

	got, err := c.ReleaseTags(t.Context(), "acme", "widget")
	if err != nil || !slices.Equal(got, []string{"v1.1.0", "v1.0.0"}) {
		t.Errorf("ReleaseTags = %v, %v, want both releases that are no draft", got, err)
	}
}

// assetHost answers every download with one status, and records how
// often it was asked and how long the client waited between.
type assetHost struct {
	client *gh.Client
	asked  int
	waits  []time.Duration
}

func newAssetHost(t *testing.T, status int, header map[string]string) *assetHost {
	t.Helper()

	h := &assetHost{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h.asked++

		if h.asked > ladderEnd {
			status = http.StatusTeapot
		}

		for k, v := range header {
			w.Header().Set(k, v)
		}

		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)

	h.client = &gh.Client{Download: srv.URL, HTTP: srv.Client(), Sleep: func(_ context.Context, d time.Duration) error {
		h.waits = append(h.waits, d)

		return nil
	}}

	return h
}

// TestAssetStatuses: which statuses a download is tried again after,
// the pauses between, and the whole refusal it ends with. The rows on
// either side of a retried status are the ones that must not be.
func TestAssetStatuses(t *testing.T) {
	t.Parallel()

	const spent = "gh: asset widget@v1.0.0/app.bin: after 4 attempts: "

	backoff := []time.Duration{3 * time.Second, 6 * time.Second, 9 * time.Second}

	for _, tc := range []struct {
		status int
		header map[string]string
		waits  []time.Duration
		// before and after are the refusal around "gh: asset <url>".
		before, after string
	}{
		{status: http.StatusNotFound, after: ": HTTP 404"},
		{status: http.StatusRequestHeaderFieldsTooLarge, after: ": HTTP 431"},
		{status: http.StatusTooManyRequests, waits: backoff, before: spent, after: ": HTTP 429: gh: transient"},
		{status: http.StatusInternalServerError, waits: backoff, before: spent, after: ": HTTP 500: gh: transient"},
		{status: http.StatusBadGateway, waits: backoff, before: spent, after: ": HTTP 502: gh: transient"},
		{
			status: http.StatusForbidden, header: map[string]string{"Retry-After": "1"},
			waits: []time.Duration{time.Second, time.Second, time.Second}, before: spent,
			after: ": HTTP 403: " + throttleSentence + " [marker: retry-after; x-ratelimit-remaining: absent;" +
				` x-ratelimit-reset: absent; x-ratelimit-resource: absent; retry-after: "1"]`,
		},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			t.Parallel()

			h := newAssetHost(t, tc.status, tc.header)
			want := tc.before + "gh: asset " + h.client.AssetURL("acme", "widget", "v1.0.0", "app.bin") + tc.after

			body, err := h.client.Asset(t.Context(), "acme", "widget", "v1.0.0", "app.bin")
			if body != nil || err == nil || err.Error() != want {
				t.Errorf("Asset = %q,\n%v\nwant\n%s", body, err, want)
			}

			if h.asked != len(tc.waits)+1 || !slices.Equal(h.waits, tc.waits) {
				t.Errorf("asked %d times with the waits %v, want one more than %v", h.asked, h.waits, tc.waits)
			}
		})
	}
}

// TestAnInterruptedWaitEndsTheDownload: the clock's refusal ends the
// ladder in its first wait, with no second request.
func TestAnInterruptedWaitEndsTheDownload(t *testing.T) {
	t.Parallel()

	interrupted := errors.New("interrupted")

	h := newAssetHost(t, http.StatusBadGateway, nil)
	h.client.Sleep = func(context.Context, time.Duration) error { return interrupted }

	_, err := h.client.Asset(t.Context(), "acme", "widget", "v1.0.0", "app.bin")
	if !errors.Is(err, interrupted) || err.Error() != "gh: asset widget@v1.0.0/app.bin: interrupted" {
		t.Errorf("Asset = %v, want the clock's own refusal", err)
	}

	if h.asked != 1 {
		t.Errorf("the host was asked %d times, want once", h.asked)
	}
}

// roundTrip is a transport that answers without a network.
type roundTrip func(*http.Request) *http.Response

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

// watchedBody records that it was closed.
type watchedBody struct {
	io.Reader

	closed bool
}

func (b *watchedBody) Close() error {
	b.closed = true

	return nil
}

// answering is a client every request of which is answered with one
// status and one body.
func answering(status int, body io.ReadCloser) *gh.Client {
	return &gh.Client{Sleep: noWait, HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) *http.Response {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: body, Request: r}
	})}}
}

// zeros never ends, and counts what was read of it.
type zeros struct{ read int }

func (z *zeros) Read(p []byte) (int, error) {
	clear(p)

	z.read += len(p)

	return len(p), nil
}

// TestResponsesAreReadToTheBoundAndClosed: an answer's body is closed
// whichever host sent it, one as long as the bound arrives whole, and no
// host can fill the memory of a run.
func TestResponsesAreReadToTheBoundAndClosed(t *testing.T) {
	t.Parallel()

	const bound = 64 << 20

	t.Run("the API", func(t *testing.T) {
		t.Parallel()

		body := &watchedBody{Reader: strings.NewReader("jobs: {}\n")}

		got, found, err := answering(http.StatusOK, body).FileAt(t.Context(), "acme", "widget", "ci.yml", "v1")
		if err != nil || !found || string(got) != "jobs: {}\n" {
			t.Fatalf("FileAt = %q, %v, %v", got, found, err)
		}

		if !body.closed {
			t.Error("the answer's body was left open")
		}
	})

	t.Run("the download host", func(t *testing.T) {
		t.Parallel()

		body := &watchedBody{Reader: io.LimitReader(&zeros{}, bound)}

		got, err := answering(http.StatusOK, body).Asset(t.Context(), "acme", "widget", "v1", "app.bin")
		if err != nil || len(got) != bound {
			t.Fatalf("Asset read %d bytes, %v, want all %d", len(got), err, bound)
		}

		if !body.closed {
			t.Error("the download's body was left open")
		}
	})

	// What becomes of a longer answer is not this test's to say: one byte
	// past the bound is enough to know that there is one.
	t.Run("an answer longer than the bound", func(t *testing.T) {
		t.Parallel()

		longer := &zeros{}

		//nolint:errcheck // how much was read is the question, not the answer
		answering(http.StatusOK, io.NopCloser(io.LimitReader(longer, bound+2))).
			Asset(t.Context(), "acme", "widget", "v1", "app.bin")

		if longer.read > bound+1 {
			t.Fatalf("Asset read %d bytes of a longer answer, want no more than %d", longer.read, bound+1)
		}
	})

	t.Run("a status below success is not success", func(t *testing.T) {
		t.Parallel()

		body := &watchedBody{Reader: strings.NewReader("not the asset")}

		got, err := answering(http.StatusSwitchingProtocols, body).Asset(t.Context(), "acme", "widget", "v1", "app.bin")
		if got != nil || err == nil || !strings.HasSuffix(err.Error(), ": HTTP 101") {
			t.Fatalf("Asset = %q, %v, want the status refused", got, err)
		}
	})
}

// TestClientEndsAnUnansweredCall: a constructed client gives one call a
// minute, end to end.
func TestClientEndsAnUnansweredCall(t *testing.T) {
	t.Parallel()

	if got := gh.New("").HTTP.Timeout; got != time.Minute {
		t.Errorf("the client's timeout is %v, want a minute", got)
	}
}

// TestRetryWaitHonoursOnlyANamedWait: any wait above none is the
// host's, however short, and no other value is.
func TestRetryWaitHonoursOnlyANamedWait(t *testing.T) {
	t.Parallel()

	const fallback = time.Minute

	for named, want := range map[time.Duration]time.Duration{
		-time.Second: fallback, 0: fallback, 1: 1, time.Second: time.Second,
	} {
		refusal := gh.ThrottleRefusal("a read", &gh.Throttle{Wait: named})
		if got := gh.RetryWait(refusal, fallback); got != want {
			t.Errorf("after a named wait of %d ns: RetryWait = %v, want %v", named, got, want)
		}
	}
}

// TestFileAtTellsAnEnvelopeFromAFile: only a base64 envelope is
// unwrapped. A repository's own JSON file can carry the envelope's keys,
// and is handed over as it is.
func TestFileAtTellsAnEnvelopeFromAFile(t *testing.T) {
	t.Parallel()

	for body, want := range map[string]string{
		`{"content": "am9iczoge30K", "encoding": "base64"}`:  "jobs: {}\n",
		`{"content": "am9iczoge30K"}`:                        `{"content": "am9iczoge30K"}`,
		`{"content": "am9iczoge30K", "encoding": "ascii"}`:   `{"content": "am9iczoge30K", "encoding": "ascii"}`,
		`{"content": "am9iczoge30K", "encoding": "unicode"}`: `{"content": "am9iczoge30K", "encoding": "unicode"}`,
	} {
		got, found, err := everyPath(t, http.StatusOK, body).FileAt(t.Context(), "acme", "widget", "a.json", "v1")
		if err != nil || !found || string(got) != want {
			t.Errorf("FileAt over %s = %q, %v, %v, want %q", body, got, found, err, want)
		}
	}
}

// TestWorkflowsAreTheFilesAtTheDefaultBranch: every entry that is no
// file is passed over, wherever it stands in the listing and though the
// forge would serve something at its path, and each file is read at the
// default branch.
func TestWorkflowsAreTheFilesAtTheDefaultBranch(t *testing.T) {
	t.Parallel()

	const dir = "/repos/acme/widget/contents/.github/workflows"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == dir {
			writeBody(w, []byte(`[{"name": "nested", "type": "dir"}, {"name": "ci.yml", "type": "file"},
			  {"name": "link.yml", "type": "symlink"}, {"name": "publish.yml", "type": "file"}]`))

			return
		}

		writeBody(w, []byte(r.URL.RequestURI()))
	}))
	t.Cleanup(srv.Close)

	got, err := (&gh.Client{Base: srv.URL, HTTP: srv.Client(), Sleep: noWait}).Workflows(t.Context(), "acme", "widget")

	want := []workflow.File{
		{Name: "ci.yml", Content: []byte(dir + "/ci.yml?ref=HEAD")},
		{Name: "publish.yml", Content: []byte(dir + "/publish.yml?ref=HEAD")},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Workflows = %q, %v, want %q", got, err, want)
	}
}

// TestFailedRunsAreTheFailures: a run that was cancelled, or has not
// ended, did not fail.
func TestFailedRunsAreTheFailures(t *testing.T) {
	t.Parallel()

	c := everyPath(t, http.StatusOK, `{"workflow_runs": [
	  {"name": "cancelled", "conclusion": "cancelled"}, {"name": "running", "conclusion": null},
	  {"name": "publish", "conclusion": "failure"}, {"name": "ci", "conclusion": "success"}]}`)

	got, err := c.FailedRuns(t.Context(), "acme", "widget", "v1.0.0")
	if err != nil || !slices.Equal(got, []string{"publish"}) {
		t.Errorf("FailedRuns = %v, %v, want the one failure", got, err)
	}
}

// listedRepos is a live forge that lists one organisation.
type listedRepos struct {
	scriptedForge

	repos []gh.Repo
}

func (l listedRepos) ListRepos(context.Context, string) ([]gh.Repo, error) { return l.repos, nil }

// TestCaptureRecordsAListingInTheForgesKeys: a recording is read by a
// person and by the other leg of a shadow run, so its keys are the
// forge's own. A visibility the listing did not state is left out.
func TestCaptureRecordsAListingInTheForgesKeys(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	live := listedRepos{repos: []gh.Repo{
		{Name: "widget", Archived: true, Visibility: "public"},
		{Name: "copy", Fork: true},
	}}

	if _, err := newCapture(t, live, dir).ListRepos(t.Context(), "acme"); err != nil {
		t.Fatal(err)
	}

	const want = `[{"name":"widget","archived":true,"fork":false,"visibility":"public"},` +
		`{"name":"copy","archived":false,"fork":true}]`

	got, err := os.ReadFile(filepath.Join(dir, "acme", "repos.json"))
	if err != nil || string(got) != want {
		t.Errorf("recorded %s, %v, want %s", got, err, want)
	}
}
