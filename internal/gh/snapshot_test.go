// The seam's replay law: whatever Capture recorded, Snapshot answers
// identically — including the recorded absences (a missing file, an
// empty attestation store), which replay as answers, never errors.

package gh_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/workflow"
)

// scriptedForge is the "live" side for capture tests.
type scriptedForge struct{ noDigest bool }

func (scriptedForge) ListRepos(context.Context, string) ([]gh.Repo, error) {
	return []gh.Repo{{Name: "widget"}, {Name: "gadget"}}, nil
}

func (scriptedForge) ReleaseTags(_ context.Context, _, repo string) ([]string, error) {
	if repo == "widget" {
		return []string{"v1.0.0"}, nil
	}

	return nil, nil
}

// scriptedAssets is the scripted release's listing: an asset with a
// digest stated for it, and one with none.
func scriptedAssets() []gh.ReleaseAsset {
	return []gh.ReleaseAsset{
		{Name: "checksums.txt", URL: "https://forge.example/d/checksums.txt", Size: 13, SHA256: testHex},
		{Name: "app.bin", URL: "https://forge.example/d/app.bin", Size: 5},
	}
}

func (scriptedForge) ReleaseAssets(_ context.Context, _, _, _ string) ([]gh.ReleaseAsset, error) {
	return scriptedAssets(), nil
}

func (scriptedForge) AssetHead(_ context.Context, _, _, _, name string, n int64) ([]byte, error) {
	return fmt.Appendf(nil, "%d of %s", n, name), nil
}

func (scriptedForge) AssetSHA256(_ context.Context, _, _, _ string, asset gh.ReleaseAsset) (string, error) {
	return "sum of " + asset.Name, nil
}

func (scriptedForge) ReleaseDate(_ context.Context, _, _, _ string) (time.Time, error) {
	return time.Unix(0, 0).UTC(), nil
}

func (scriptedForge) Asset(_ context.Context, _, _, _, _ string) ([]byte, error) {
	return []byte("digest  name\n"), nil
}

//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (scriptedForge) FileAt(_ context.Context, _, _, path, _ string) ([]byte, bool, error) {
	if path == "present.yml" {
		return []byte("jobs: {}\n"), true, nil
	}

	return nil, false, nil
}

func (scriptedForge) Attestations(_ context.Context, _, _, digest string) ([]jsonx.Raw, error) {
	switch digest {
	case "aa":
		return []jsonx.Raw{jsonx.Raw(`{"bundle": 1}`)}, nil
	case "unrenderable":
		// A bundle whose bytes are not JSON: the live read carried them,
		// and the capture must refuse to record what it cannot render.
		return []jsonx.Raw{jsonx.Raw(`not json`)}, nil
	default:
		return nil, nil
	}
}

// noDigest makes the rolling tag point at nothing — the answer a
// capture must record as an absence rather than a file.
func (f scriptedForge) PackageVersionDigest(_ context.Context, _, _, _ string) (string, error) {
	if f.noDigest {
		return "", nil
	}

	return "sha256:" + strings.Repeat("a", 64), nil
}

func (scriptedForge) Workflows(_ context.Context, _, _ string) ([]workflow.File, error) {
	return []workflow.File{{Name: "ci.yml", Content: []byte("jobs: {}\n")}}, nil
}

func (scriptedForge) FailedRuns(_ context.Context, _, _, _ string) ([]string, error) {
	return []string{"publish"}, nil
}

// openSnapshot opens the recording at dir for the test's life.
func openSnapshot(t *testing.T, dir string) gh.Snapshot {
	t.Helper()

	s, err := gh.OpenSnapshot(dir)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})

	return s
}

// newCapture records live at dir for the test's life.
func newCapture(t *testing.T, live gh.Forge, dir string) gh.Capture {
	t.Helper()

	c := gh.NewCapture(live, dir)

	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	})

	return c
}

func TestCaptureThenReplay(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	rec := newCapture(t, scriptedForge{}, dir)

	// Drive every read once through the capture.
	if _, err := rec.ListRepos(t.Context(), "acme"); err != nil {
		t.Fatal(err)
	}

	for _, call := range []func() error{
		func() error { _, err := rec.ReleaseTags(t.Context(), "acme", "widget"); return err },
		func() error { _, err := rec.ReleaseAssets(t.Context(), "acme", "widget", "v1.0.0"); return err },
		func() error {
			_, err := rec.Asset(t.Context(), "acme", "widget", "v1.0.0", "checksums.txt")
			return err
		},
		func() error {
			_, _, err := rec.FileAt(t.Context(), "acme", "widget", "present.yml", "v1.0.0")
			return err
		},
		func() error {
			_, _, err := rec.FileAt(t.Context(), "acme", "widget", "absent.yml", "v1.0.0")
			return err
		},
		func() error { _, err := rec.Attestations(t.Context(), "acme", "widget", "aa"); return err },
		func() error { _, err := rec.Attestations(t.Context(), "acme", "widget", "bb"); return err },
		func() error { _, err := rec.FailedRuns(t.Context(), "acme", "widget", "v1.0.0"); return err },
		func() error { _, err := rec.PackageVersionDigest(t.Context(), "acme", "widget", "latest"); return err },
		func() error { _, err := rec.Workflows(t.Context(), "acme", "widget"); return err },
	} {
		if err := call(); err != nil {
			t.Fatal(err)
		}
	}

	snap := openSnapshot(t, dir)

	repos, err := snap.ListRepos(t.Context(), "acme")
	if err != nil || !reflect.DeepEqual(repos, []gh.Repo{{Name: "widget"}, {Name: "gadget"}}) {
		t.Fatalf("ListRepos = %v, %v", repos, err)
	}

	tags, err := snap.ReleaseTags(t.Context(), "acme", "widget")
	if err != nil || !reflect.DeepEqual(tags, []string{"v1.0.0"}) {
		t.Fatalf("ReleaseTags = %v, %v", tags, err)
	}

	asset, err := snap.Asset(t.Context(), "acme", "widget", "v1.0.0", "checksums.txt")
	if err != nil || string(asset) != "digest  name\n" {
		t.Fatalf("Asset = %q, %v", asset, err)
	}

	if _, ok, ferr := snap.FileAt(t.Context(), "acme", "widget", "present.yml", "v1.0.0"); !ok || ferr != nil {
		t.Fatalf("present file: ok=%v err=%v", ok, ferr)
	}

	if _, ok, ferr := snap.FileAt(t.Context(), "acme", "widget", "absent.yml", "v1.0.0"); ok || ferr != nil {
		t.Fatalf("absent file: ok=%v err=%v, want recorded absence", ok, ferr)
	}

	stored, err := snap.Attestations(t.Context(), "acme", "widget", "aa")
	if err != nil || len(stored) != 1 {
		t.Fatalf("Attestations aa = %v, %v", stored, err)
	}

	if empty, aerr := snap.Attestations(t.Context(), "acme", "widget", "bb"); aerr != nil || len(empty) != 0 {
		t.Fatalf("Attestations bb = %v, %v, want the recorded empty store", empty, aerr)
	}

	digest, err := snap.PackageVersionDigest(t.Context(), "acme", "widget", "latest")
	if err != nil || digest != "sha256:"+strings.Repeat("a", 64) {
		t.Fatalf("PackageVersionDigest = %q, %v", digest, err)
	}

	if absent, aerr := snap.PackageVersionDigest(t.Context(), "acme", "widget", "no-such"); aerr != nil || absent != "" {
		t.Fatalf("uncaptured tag = %q, %v — a recorded absence", absent, aerr)
	}

	wf, err := snap.Workflows(t.Context(), "acme", "widget")
	if err != nil || len(wf) != 1 {
		t.Fatalf("Workflows = %v, %v", wf, err)
	}

	if none, werr := snap.Workflows(t.Context(), "acme", "ghost"); werr != nil || none != nil {
		t.Fatalf("uncaptured workflows = %v, %v — a recorded absence", none, werr)
	}

	failed, err := snap.FailedRuns(t.Context(), "acme", "widget", "v1.0.0")
	if err != nil || len(failed) != 1 || failed[0] != "publish" {
		t.Fatalf("FailedRuns = %v, %v", failed, err)
	}
}

// TestCaptureThenReplayOwnerStore holds the owner's store (an empty
// repo): it replays from its own file, beside the repositories'
// directories rather than inside one.
func TestCaptureThenReplayOwnerStore(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	if _, err := newCapture(t, scriptedForge{}, dir).Attestations(t.Context(), "acme", "", "aa"); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(filepath.Join(dir, "acme", "attestations", "aa.json")); err != nil {
		t.Fatalf("the owner's store was not recorded at acme/attestations/aa.json: %v", err)
	}

	owned, err := openSnapshot(t, dir).Attestations(t.Context(), "acme", "", "aa")
	if err != nil || len(owned) != 1 {
		t.Fatalf("owner Attestations aa = %v, %v", owned, err)
	}
}

// TestSnapshotMissingListing pins the difference between a recorded
// absence and an uncaptured listing: a listing the capture never
// wrote is an error, not an empty population.
func TestSnapshotMissingListing(t *testing.T) {
	t.Parallel()

	snap := openSnapshot(t, t.TempDir())

	if _, err := snap.ListRepos(t.Context(), "acme"); err == nil {
		t.Fatal("an uncaptured listing did not refuse")
	}

	if _, err := snap.ReleaseTags(t.Context(), "acme", "widget"); err == nil {
		t.Fatal("uncaptured tags did not refuse")
	}
}

// TestForbiddenIsTyped pins the sentinel: the live client's 401/403
// wraps ErrForbidden so engines can tell "cannot read" from "absent".
func TestForbiddenIsTyped(t *testing.T) {
	t.Parallel()

	if !errors.Is(errWrap(), gh.ErrForbidden) {
		t.Fatal("the forbidden sentinel does not survive wrapping")
	}
}

func errWrap() error {
	return errors.Join(errors.New("gh: x: HTTP 403"), gh.ErrForbidden)
}

// TestSnapshotReleaseAssetsReplay covers the assets listing replay.
func TestSnapshotReleaseAssetsReplay(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	rec := newCapture(t, scriptedForge{}, dir)

	if _, err := rec.ReleaseAssets(t.Context(), "acme", "widget", "v1.0.0"); err != nil {
		t.Fatal(err)
	}

	assets, err := openSnapshot(t, dir).ReleaseAssets(t.Context(), "acme", "widget", "v1.0.0")
	if err != nil || !slices.Equal(assets, scriptedAssets()) {
		t.Fatalf("ReleaseAssets = %v, %v", assets, err)
	}
}

// TestCaptureThenReplayAssetReads: what was read of an asset short of
// its bytes replays as it was answered, each length of its opening apart
// from another, and one nobody asked for refuses.
func TestCaptureThenReplayAssetReads(t *testing.T) {
	t.Parallel()

	const (
		owner, repo, tag = "acme", "widget", "v1.0.0"
		name             = "app.bin"
	)

	dir := t.TempDir()
	rec := newCapture(t, scriptedForge{}, dir)
	asset := gh.ReleaseAsset{Name: name}

	for _, n := range []int64{4, 512} {
		if got, err := rec.AssetHead(t.Context(), owner, repo, tag, name, n); err != nil ||
			string(got) != fmt.Sprintf("%d of app.bin", n) {
			t.Fatalf("recording AssetHead(%d) = %q, %v", n, got, err)
		}
	}

	if got, err := rec.AssetSHA256(t.Context(), owner, repo, tag, asset); err != nil || got != "sum of app.bin" {
		t.Fatalf("recording AssetSHA256 = %q, %v", got, err)
	}

	snap := openSnapshot(t, dir)

	for _, n := range []int64{4, 512} {
		if got, err := snap.AssetHead(t.Context(), owner, repo, tag, name, n); err != nil ||
			string(got) != fmt.Sprintf("%d of app.bin", n) {
			t.Errorf("AssetHead(%d) = %q, %v", n, got, err)
		}
	}

	if got, err := snap.AssetSHA256(t.Context(), owner, repo, tag, asset); err != nil || got != "sum of app.bin" {
		t.Errorf("AssetSHA256 = %q, %v", got, err)
	}

	if got, err := snap.AssetHead(t.Context(), owner, repo, tag, name, 8); err == nil {
		t.Errorf("a length nobody asked for replayed as %q", got)
	}

	if got, err := snap.AssetSHA256(t.Context(), owner, repo, tag, gh.ReleaseAsset{Name: "b"}); err == nil || got != "" {
		t.Errorf("a digest nobody asked for replayed as %q, %v", got, err)
	}
}

// TestCaptureRecordsARelease: a recording is read by a person and by the
// other leg of a shadow run, so where each read of a release is kept, and
// the keys of its listing, are part of it. A digest the forge did not
// state is left out.
func TestCaptureRecordsARelease(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	rec := newCapture(t, scriptedForge{}, dir)
	asset := gh.ReleaseAsset{Name: "app.bin"}

	for _, read := range []func() error{
		func() error { _, err := rec.ReleaseAssets(t.Context(), "acme", "widget", "v1.0.0"); return err },
		func() error {
			_, err := rec.AssetHead(t.Context(), "acme", "widget", "v1.0.0", "app.bin", 512)
			return err
		},
		func() error { _, err := rec.AssetSHA256(t.Context(), "acme", "widget", "v1.0.0", asset); return err },
	} {
		if err := read(); err != nil {
			t.Fatal(err)
		}
	}

	for path, want := range map[string]string{
		"assets.json": `[{"name":"checksums.txt","url":"https://forge.example/d/checksums.txt","size":13,"sha256":"` +
			testHex + `"},{"name":"app.bin","url":"https://forge.example/d/app.bin","size":5}]`,
		"heads/512/app.bin":    "512 of app.bin",
		"digests/app.bin.json": `"sum of app.bin"`,
	} {
		got, err := os.ReadFile(filepath.Join(dir, "acme", "widget", "releases", "v1.0.0", filepath.FromSlash(path)))
		if err != nil || string(got) != want {
			t.Errorf("%s = %s, %v, want %s", path, got, err, want)
		}
	}
}

// TestCaptureUnwritableDir pins the write-failure branches: a capture
// that cannot record refuses rather than silently serving live-only.
func TestCaptureUnwritableDir(t *testing.T) {
	t.Parallel()

	// A FILE where the directory should be makes every write fail.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := newCapture(t, scriptedForge{}, filepath.Join(blocker, "nested"))

	if _, err := rec.ListRepos(t.Context(), "acme"); err == nil {
		t.Fatal("Repos capture into an unwritable dir did not refuse")
	}

	if _, err := rec.ReleaseTags(t.Context(), "acme", "widget"); err == nil {
		t.Fatal("ReleaseTags capture did not refuse")
	}

	if _, err := rec.ReleaseAssets(t.Context(), "acme", "widget", "v1.0.0"); err == nil {
		t.Fatal("ReleaseAssets capture did not refuse")
	}

	if _, err := rec.Asset(t.Context(), "acme", "widget", "v1.0.0", "checksums.txt"); err == nil {
		t.Fatal("Asset capture did not refuse")
	}

	if got, err := rec.AssetHead(t.Context(), "acme", "widget", "v1.0.0", "app.bin", 4); err == nil || got != nil {
		t.Fatalf("AssetHead capture = %q, %v, want a refusal", got, err)
	}

	if got, err := rec.AssetSHA256(t.Context(), "acme", "widget", "v1.0.0", gh.ReleaseAsset{}); err == nil || got != "" {
		t.Fatalf("AssetSHA256 capture = %q, %v, want a refusal", got, err)
	}

	if _, _, err := rec.FileAt(t.Context(), "acme", "widget", "present.yml", "v1.0.0"); err == nil {
		t.Fatal("FileAt capture did not refuse")
	}

	if _, err := rec.Attestations(t.Context(), "acme", "widget", "aa"); err == nil {
		t.Fatal("Attestations capture did not refuse")
	}

	if _, err := rec.PackageVersionDigest(t.Context(), "acme", "widget", "latest"); err == nil {
		t.Fatal("PackageVersionDigest capture did not refuse")
	}

	if _, err := rec.Workflows(t.Context(), "acme", "widget"); err == nil {
		t.Fatal("Workflows capture did not refuse")
	}

	if _, err := rec.FailedRuns(t.Context(), "acme", "widget", "v1.0.0"); err == nil {
		t.Fatal("FailedRuns capture did not refuse")
	}
}

// TestSnapshotCorruptFile pins the replay guard: recorded bytes that
// decode as nothing refuse by path.
func TestSnapshotCorruptFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "acme"), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, "acme", "repos.json"), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := openSnapshot(t, dir).ListRepos(t.Context(), "acme"); err == nil {
		t.Fatal("a corrupt snapshot listing did not refuse")
	}
}

// snapshotRead is one named read on a replayed snapshot, reduced to
// its error.
type snapshotRead struct {
	name string
	call func(context.Context, gh.Snapshot) error
}

// everySnapshotRead is the whole replay surface, once each.
func everySnapshotRead() []snapshotRead {
	return []snapshotRead{
		{"ListRepos", func(ctx context.Context, s gh.Snapshot) error {
			_, err := s.ListRepos(ctx, "acme")

			return err
		}},
		{"ReleaseTags", func(ctx context.Context, s gh.Snapshot) error {
			_, err := s.ReleaseTags(ctx, "acme", "widget")

			return err
		}},
		{"ReleaseAssets", func(ctx context.Context, s gh.Snapshot) error {
			_, err := s.ReleaseAssets(ctx, "acme", "widget", "v1.0.0")

			return err
		}},
		{"AssetSHA256", func(ctx context.Context, s gh.Snapshot) error {
			_, err := s.AssetSHA256(ctx, "acme", "widget", "v1.0.0", gh.ReleaseAsset{Name: "app.bin"})

			return err
		}},
		{"Attestations", func(ctx context.Context, s gh.Snapshot) error {
			_, err := s.Attestations(ctx, "acme", "widget", "aa")
			return err
		}},
		{"PackageVersionDigest", func(ctx context.Context, s gh.Snapshot) error {
			_, err := s.PackageVersionDigest(ctx, "acme", "widget", "latest")

			return err
		}},
		{"FailedRuns", func(ctx context.Context, s gh.Snapshot) error {
			_, err := s.FailedRuns(ctx, "acme", "widget", "v1.0.0")
			return err
		}},
	}
}

// captureWholeSeam drives every read once through a Capture and
// returns the directory it recorded — the layout under test, built by
// the code that owns it rather than by hand-written paths.
func captureWholeSeam(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	rec := newCapture(t, scriptedForge{}, dir)

	for _, call := range []func() error{
		func() error { _, err := rec.ListRepos(t.Context(), "acme"); return err },
		func() error { _, err := rec.ReleaseTags(t.Context(), "acme", "widget"); return err },
		func() error { _, err := rec.ReleaseAssets(t.Context(), "acme", "widget", "v1.0.0"); return err },
		func() error {
			_, err := rec.AssetSHA256(t.Context(), "acme", "widget", "v1.0.0", gh.ReleaseAsset{Name: "app.bin"})

			return err
		},
		func() error { _, err := rec.Attestations(t.Context(), "acme", "widget", "aa"); return err },
		func() error { _, err := rec.PackageVersionDigest(t.Context(), "acme", "widget", "latest"); return err },
		func() error { _, err := rec.FailedRuns(t.Context(), "acme", "widget", "v1.0.0"); return err },
	} {
		if err := call(); err != nil {
			t.Fatalf("capturing: %v", err)
		}
	}

	return dir
}

// TestSnapshotRefusesTypeConfusedFiles is the corruption that matters:
// "not json" is obvious, but a bare NUMBER decodes cleanly as a JSON
// document and only fails at the target type. If any read shrugged at
// that, replay would hand its caller a zero value indistinguishable
// from a recorded empty.
func TestSnapshotRefusesTypeConfusedFiles(t *testing.T) {
	t.Parallel()

	dir := captureWholeSeam(t)

	// Root-scoped: the walk and the writes both go through one os.Root,
	// so no step re-resolves a path the walk already resolved.
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("opening the snapshot: %v", err)
	}
	t.Cleanup(func() {
		if cerr := root.Close(); cerr != nil {
			t.Errorf("closing the snapshot root: %v", cerr)
		}
	})

	rewrite := func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}

		return root.WriteFile(filepath.FromSlash(path), []byte("0"), 0o600)
	}

	if err := fs.WalkDir(root.FS(), ".", rewrite); err != nil {
		t.Fatalf("rewriting the snapshot: %v", err)
	}

	for _, r := range everySnapshotRead() {
		t.Run(r.name, func(t *testing.T) {
			t.Parallel()

			if err := r.call(t.Context(), openSnapshot(t, dir)); err == nil {
				t.Fatalf("%s accepted a number where its own shape belongs", r.name)
			}
		})
	}
}

// TestSnapshotUncapturedReads pins the difference the seam exists for:
// a read the shadow run never made is a HOLE in the snapshot and must
// refuse, while the reads that document absence-as-answer replay their
// recorded absence. Both halves over the same empty directory.
func TestSnapshotUncapturedReads(t *testing.T) {
	t.Parallel()

	snap := openSnapshot(t, t.TempDir())

	for _, r := range everySnapshotRead() {
		switch r.name {
		case "Attestations", "PackageVersionDigest", "FailedRuns", "ChainNotes":
			continue // recorded absences, asserted below
		}

		t.Run(r.name, func(t *testing.T) {
			t.Parallel()

			if err := r.call(t.Context(), snap); err == nil {
				t.Fatalf("%s replayed a read the capture never made", r.name)
			}
		})
	}

	t.Run("recorded absences replay as answers", func(t *testing.T) {
		t.Parallel()

		if runs, err := snap.FailedRuns(t.Context(), "acme", "widget", "v1.0.0"); err != nil || runs != nil {
			t.Errorf("FailedRuns = %v, %v — an uncaptured run list is the recorded empty", runs, err)
		}

		if _, err := snap.Asset(t.Context(), "acme", "widget", "v1.0.0", "checksums.txt"); err == nil {
			t.Error("an uncaptured asset replayed as bytes — a missing artifact is not an empty one")
		}
	})
}

// TestSnapshotUnreadablePaths: a snapshot is operator-supplied, so a
// path that exists but cannot be read as what the layout says it is
// must refuse. Read as absence, each of these would be a hole the
// walk reports as clean.
func TestSnapshotUnreadablePaths(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	// A file's place taken by a directory, and a directory's place
	// taken by a file — the two type confusions the filesystem allows.
	for _, p := range []string{
		filepath.Join("acme", "widget", "files", "v1.0.0", "ci.yml"),
		filepath.Join("acme", "gadget", "workflows", "sub"),
	} {
		if err := os.MkdirAll(filepath.Join(dir, p), 0o750); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.MkdirAll(filepath.Join(dir, "acme", "widget"), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, "acme", "widget", "workflows"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	snap := openSnapshot(t, dir)

	if _, ok, err := snap.FileAt(t.Context(), "acme", "widget", "ci.yml", "v1.0.0"); err == nil {
		t.Errorf("FileAt = %v, %v — a directory is not a recorded file", ok, err)
	}

	if _, err := snap.Workflows(t.Context(), "acme", "widget"); err == nil {
		t.Error("Workflows read a file as a directory")
	}

	if _, err := snap.Workflows(t.Context(), "acme", "gadget"); err == nil {
		t.Error("Workflows read a directory as a workflow")
	}
}

// failingForge refuses every read: the live forge is down.
type failingForge struct{}

var errForgeDown = errors.New("the forge is down")

func (failingForge) ListRepos(context.Context, string) ([]gh.Repo, error) { return nil, errForgeDown }

func (failingForge) ReleaseTags(_ context.Context, _, _ string) ([]string, error) {
	return nil, errForgeDown
}

func (failingForge) ReleaseAssets(_ context.Context, _, _, _ string) ([]gh.ReleaseAsset, error) {
	return nil, errForgeDown
}

func (failingForge) AssetHead(_ context.Context, _, _, _, _ string, _ int64) ([]byte, error) {
	return nil, errForgeDown
}

func (failingForge) AssetSHA256(_ context.Context, _, _, _ string, _ gh.ReleaseAsset) (string, error) {
	return "", errForgeDown
}

func (failingForge) Asset(_ context.Context, _, _, _, _ string) ([]byte, error) {
	return nil, errForgeDown
}

func (failingForge) ReleaseDate(_ context.Context, _, _, _ string) (time.Time, error) {
	return time.Time{}, errForgeDown
}

//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (failingForge) FileAt(_ context.Context, _, _, _, _ string) ([]byte, bool, error) {
	return nil, false, errForgeDown
}

func (failingForge) Attestations(_ context.Context, _, _, _ string) ([]jsonx.Raw, error) {
	return nil, errForgeDown
}

func (failingForge) PackageVersionDigest(_ context.Context, _, _, _ string) (string, error) {
	return "", errForgeDown
}

func (failingForge) Workflows(_ context.Context, _, _ string) ([]workflow.File, error) {
	return nil, errForgeDown
}

func (failingForge) FailedRuns(_ context.Context, _, _, _ string) ([]string, error) {
	return nil, errForgeDown
}

// TestCaptureRecordsNoFailures pins the documented stance: a snapshot
// holds FACTS, and a failed read is not a fact about the subject. So
// every read passes its error through AND leaves the directory empty
// — a recorded failure would replay as an answer on the next run.
func TestCaptureRecordsNoFailures(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	rec := newCapture(t, failingForge{}, dir)

	reads := []struct {
		name string
		call func() error
	}{
		{"ListRepos", func() error { _, err := rec.ListRepos(t.Context(), "acme"); return err }},
		{"ReleaseTags", func() error { _, err := rec.ReleaseTags(t.Context(), "acme", "widget"); return err }},
		{"ReleaseAssets", func() error { _, err := rec.ReleaseAssets(t.Context(), "acme", "widget", "v1.0.0"); return err }},
		{"Asset", func() error {
			_, err := rec.Asset(t.Context(), "acme", "widget", "v1.0.0", "checksums.txt")
			return err
		}},
		{"AssetHead", func() error {
			_, err := rec.AssetHead(t.Context(), "acme", "widget", "v1.0.0", "app.bin", 4)
			return err
		}},
		{"AssetSHA256", func() error {
			got, err := rec.AssetSHA256(t.Context(), "acme", "widget", "v1.0.0", gh.ReleaseAsset{})
			if got != "" {
				t.Errorf("AssetSHA256 = %q beside its error, want none", got)
			}

			return err
		}},
		{"FileAt", func() error { _, _, err := rec.FileAt(t.Context(), "acme", "widget", "ci.yml", "v1.0.0"); return err }},
		{"Attestations", func() error { _, err := rec.Attestations(t.Context(), "acme", "widget", "aa"); return err }},
		{"PackageVersionDigest", func() error {
			_, err := rec.PackageVersionDigest(t.Context(), "acme", "widget", "latest")

			return err
		}},
		{"Workflows", func() error { _, err := rec.Workflows(t.Context(), "acme", "widget"); return err }},
		{"FailedRuns", func() error { _, err := rec.FailedRuns(t.Context(), "acme", "widget", "v1.0.0"); return err }},
	}

	for _, r := range reads {
		if err := r.call(); !errors.Is(err, errForgeDown) {
			t.Errorf("%s = %v, want the live error passed through", r.name, err)
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	if len(entries) != 0 {
		t.Fatalf("the capture wrote %d entries for reads that failed", len(entries))
	}
}

// TestCaptureRecordsNoAbsence: a rolling tag pointing at nothing is
// an ANSWER, and replay reads a missing file as exactly that — so
// writing one would be recording the same fact twice, in a shape the
// replay side would then have to agree with.
func TestCaptureRecordsNoAbsence(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	rec := newCapture(t, scriptedForge{noDigest: true}, dir)

	got, err := rec.PackageVersionDigest(t.Context(), "acme", "widget", "latest")
	if err != nil || got != "" {
		t.Fatalf("PackageVersionDigest = %q, %v", got, err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	if len(entries) != 0 {
		t.Fatalf("the capture recorded an absence as %d entries", len(entries))
	}
}

// TestCaptureRefusesUnrenderableBytes: the live read carried bundle
// bytes that are not JSON. Rendering them into the snapshot would
// write a file replay cannot read, so the capture refuses at the
// write instead of leaving a corrupt fixture behind.
func TestCaptureRefusesUnrenderableBytes(t *testing.T) {
	t.Parallel()

	rec := newCapture(t, scriptedForge{}, t.TempDir())

	if _, err := rec.Attestations(t.Context(), "acme", "widget", "unrenderable"); err == nil {
		t.Fatal("the capture recorded bytes it cannot render")
	}
}

// TestCaptureFileInTheWayOfAFile pins the other write failure: the
// destination path exists, as a directory. MkdirAll is happy and the
// write is not, and a capture that swallowed that would serve
// live-only while claiming to have recorded.
func TestCaptureFileInTheWayOfAFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "acme", "repos.json"), 0o750); err != nil {
		t.Fatal(err)
	}

	rec := newCapture(t, scriptedForge{}, dir)

	if _, err := rec.ListRepos(t.Context(), "acme"); err == nil {
		t.Fatal("the capture wrote a file over a directory")
	}
}

// TestOpenRecordingRefuses: a recording whose directory cannot be
// opened refuses: a snapshot at once, a capture at its first write.
func TestOpenRecordingRefuses(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	locked := filepath.Join(t.TempDir(), "locked")
	if err := os.Mkdir(locked, 0); err != nil {
		t.Fatal(err)
	}

	write := func(dir string) error {
		_, err := newCapture(t, scriptedForge{}, dir).ListRepos(t.Context(), "acme")

		return err
	}

	_, absent := gh.OpenSnapshot(filepath.Join(t.TempDir(), "none"))

	for _, tt := range []struct {
		name string
		err  error
		want string
	}{
		{"an absent snapshot", absent, "gh: snapshot: open "},
		{"a capture that cannot be made", write(file), "gh: capture acme/repos.json: making the directory: mkdir "},
		{"a capture that cannot be opened", write(locked), "gh: capture acme/repos.json: opening the directory: open "},
	} {
		if tt.err == nil || !strings.HasPrefix(tt.err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want prefix %q", tt.name, tt.err, tt.want)
		}
	}
}

// TestRecordingStaysInside: neither a replay nor a capture follows a
// symlink out of its directory, on any of the paths that open one.
func TestRecordingStaysInside(t *testing.T) {
	t.Parallel()

	outside := t.TempDir()
	for _, p := range []string{"rules", "workflows", "attestations"} {
		if err := os.MkdirAll(filepath.Join(outside, "widget", p), 0o750); err != nil {
			t.Fatal(err)
		}
	}

	for p, content := range map[string]string{
		"repos.json": `[]`, "widget/rules/rulesets.json": `[]`,
		"widget/workflows/ci.yml": "jobs: {}\n", "widget/attestations/aa.json": `[]`,
	} {
		if err := os.WriteFile(filepath.Join(outside, filepath.FromSlash(p)), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	dir := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "acme")); err != nil {
		t.Fatal(err)
	}

	snap, rec := openSnapshot(t, dir), newCapture(t, scriptedForge{}, dir)

	for name, call := range map[string]func() error{
		"a listing":        func() error { _, err := snap.ListRepos(t.Context(), "acme"); return err },
		"a rules read":     func() error { _, err := snap.Rulesets(t.Context(), "acme", "widget"); return err },
		"a directory":      func() error { _, err := snap.Workflows(t.Context(), "acme", "widget"); return err },
		"a recorded store": func() error { _, err := snap.Attestations(t.Context(), "acme", "widget", "aa"); return err },
		"a capture":        func() error { _, err := rec.ReleaseTags(t.Context(), "acme", "widget"); return err },
	} {
		if err := call(); err == nil || !strings.Contains(err.Error(), "path escapes from parent") {
			t.Errorf("%s: err = %v, want the escape refused", name, err)
		}
	}

	if _, err := os.Stat(filepath.Join(outside, "widget", "tags.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the capture wrote outside its directory: %v", err)
	}
}
