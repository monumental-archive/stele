// The snapshot leg of the seam: Capture wraps the live Forge and
// records every answer to a directory; Snapshot replays that
// directory as a Forge. Shadow runs feed the bash and Go legs the
// SAME captured bytes — with a live API, the two legs can genuinely
// see different states between reads, and divergence investigation
// chases phantoms. The layout is human-readable on purpose: a
// snapshot is also a test fixture and a fuzz corpus.

package gh

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/workflow"
)

// Snapshot file modes: a snapshot is shareable evidence, owner-writable.
const (
	dirPerm  = 0o750
	filePerm = 0o600
)

func decodeBase64Lenient(s string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(s, "\n", ""))
	if err != nil {
		return nil, fmt.Errorf("gh: base64: %w", err)
	}

	return decoded, nil
}

// Snapshot replays a captured directory as a Forge. A file absent
// from the snapshot is the recorded absence: capture is walk-driven,
// so the snapshot covers exactly what the walk read.
type Snapshot struct {
	root *os.Root
}

// OpenSnapshot opens the recording at dir. The replay reads through the
// one opened directory, so no recorded path leads out of it; Close
// closes it.
func OpenSnapshot(dir string) (Snapshot, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Snapshot{}, fmt.Errorf("gh: snapshot: %w", err)
	}

	return Snapshot{root: root}, nil
}

// Close closes the recording's directory.
func (s Snapshot) Close() error {
	if err := s.root.Close(); err != nil {
		return fmt.Errorf("gh: snapshot: %w", err)
	}

	return nil
}

// seg escapes one path segment for the filesystem.
func seg(s string) string { return url.PathEscape(s) }

// unseg reverses seg, so a name that survived capture survives
// replay. A segment that will not unescape is returned as it was
// read: the file is there either way, and inventing a name for it
// would be worse than reporting the one on disk.
func unseg(s string) string {
	if decoded, err := url.PathUnescape(s); err == nil {
		return decoded
	}

	return s
}

// decodeInto adapts the generic decode to a pointer target.
func decodeInto(raw jsonx.Raw, into any) error {
	switch t := into.(type) {
	case *[]Repo:
		v, err := jsonx.DecodeBytes[[]Repo](raw)
		if err != nil {
			return err
		}

		*t = *v
	case *[]ReleaseAsset:
		v, err := jsonx.DecodeBytes[[]ReleaseAsset](raw)
		if err != nil {
			return err
		}

		*t = *v
	case *[]string:
		v, err := jsonx.DecodeBytes[[]string](raw)
		if err != nil {
			return err
		}

		*t = *v
	case *string:
		v, err := jsonx.DecodeBytes[string](raw)
		if err != nil {
			return err
		}

		*t = *v
	case *[]jsonx.Raw:
		v, err := jsonx.DecodeBytes[[]jsonx.Raw](raw)
		if err != nil {
			return err
		}

		*t = *v
	default:
		return errors.New("unsupported snapshot decode target")
	}

	return nil
}

// ListRepos implements RepoLister.
func (s Snapshot) ListRepos(_ context.Context, org string) ([]Repo, error) {
	var out []Repo
	if err := s.readJSON(filepath.Join(seg(org), "repos.json"), &out); err != nil {
		return nil, err
	}

	return out, nil
}

// ReleaseTags implements Forge.
func (s Snapshot) ReleaseTags(_ context.Context, owner, repo string) ([]string, error) {
	var out []string
	if err := s.readJSON(filepath.Join(seg(owner), seg(repo), "tags.json"), &out); err != nil {
		return nil, err
	}

	return out, nil
}

// ReleaseAssets implements Forge.
func (s Snapshot) ReleaseAssets(_ context.Context, owner, repo, tag string) ([]ReleaseAsset, error) {
	var out []ReleaseAsset
	if err := s.readJSON(filepath.Join(seg(owner), seg(repo), "releases", seg(tag), "assets.json"), &out); err != nil {
		return nil, err
	}

	return out, nil
}

// ReleaseDate implements Forge.
func (s Snapshot) ReleaseDate(_ context.Context, owner, repo, tag string) (time.Time, error) {
	var stamped string
	if err := s.readJSON(filepath.Join(seg(owner), seg(repo), "releases", seg(tag), "published.json"),
		&stamped); err != nil {
		return time.Time{}, err
	}

	when, err := time.Parse(time.RFC3339, stamped)
	if err != nil {
		return time.Time{}, fmt.Errorf("gh: snapshot release %s/%s@%s: %w", owner, repo, tag, err)
	}

	return when, nil
}

// Asset implements Forge.
func (s Snapshot) Asset(_ context.Context, owner, repo, tag, name string) ([]byte, error) {
	b, err := s.root.ReadFile(filepath.Join(seg(owner), seg(repo), "releases", seg(tag), "assets", seg(name)))
	if err != nil {
		return nil, fmt.Errorf("gh: snapshot asset %s@%s/%s: %w", repo, tag, name, err)
	}

	return b, nil
}

// headPath is where the first n bytes of an asset are recorded: apart
// for each n, since another length is another question.
func headPath(owner, repo, tag, name string, n int64) string {
	return filepath.Join(seg(owner), seg(repo), "releases", seg(tag), "heads", strconv.FormatInt(n, 10), seg(name))
}

// digestPath is where the digest taken of an asset's bytes is recorded.
func digestPath(owner, repo, tag, name string) string {
	return filepath.Join(seg(owner), seg(repo), "releases", seg(tag), "digests", seg(name)+".json")
}

// AssetHead implements Forge.
func (s Snapshot) AssetHead(_ context.Context, owner, repo, tag, name string, n int64) ([]byte, error) {
	return s.readRaw(headPath(owner, repo, tag, name, n))
}

// AssetSHA256 implements Forge.
func (s Snapshot) AssetSHA256(_ context.Context, owner, repo, tag string, asset ReleaseAsset) (string, error) {
	var out string
	if err := s.readJSON(digestPath(owner, repo, tag, asset.Name), &out); err != nil {
		return "", err
	}

	return out, nil
}

// FileAt implements Forge. Absence is recorded as a missing file.
//
//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (s Snapshot) FileAt(_ context.Context, owner, repo, path, ref string) ([]byte, bool, error) {
	b, rerr := s.root.ReadFile(filepath.Join(seg(owner), seg(repo), "files", seg(ref), seg(path)))
	if errors.Is(rerr, fs.ErrNotExist) {
		return nil, false, nil
	}

	if rerr != nil {
		return nil, false, fmt.Errorf("gh: snapshot file %s:%s: %w", ref, path, rerr)
	}

	return b, true, nil
}

// Attestations implements Forge. The owner's store (an empty repo)
// lives at <owner>/attestations/, beside the repositories' directories:
// a digest's file name can never be one of a repository's own entries.
func (s Snapshot) Attestations(_ context.Context, owner, repo, sha256Hex string) ([]jsonx.Raw, error) {
	p := filepath.Join(seg(owner), seg(repo), "attestations", sha256Hex+".json")
	if _, err := s.root.Stat(p); errors.Is(err, fs.ErrNotExist) {
		return nil, nil // recorded empty store
	}

	var out []jsonx.Raw
	if err := s.readJSON(p, &out); err != nil {
		return nil, err
	}

	return out, nil
}

// PackageVersionDigest implements Forge.
func (s Snapshot) PackageVersionDigest(_ context.Context, org, pkg, tag string) (string, error) {
	p := filepath.Join(seg(org), "packages", seg(pkg), seg(tag)+".json")
	if _, err := s.root.Stat(p); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}

	var out string
	if err := s.readJSON(p, &out); err != nil {
		return "", err
	}

	return out, nil
}

// Workflows implements Forge.
func (s Snapshot) Workflows(_ context.Context, owner, repo string) ([]workflow.File, error) {
	dir := filepath.Join(seg(owner), seg(repo), "workflows")

	entries, err := fs.ReadDir(s.root.FS(), dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, fmt.Errorf("gh: snapshot workflows of %s/%s: %w", owner, repo, err)
	}

	var out []workflow.File

	for _, e := range entries {
		b, rerr := s.root.ReadFile(filepath.Join(dir, e.Name()))
		if rerr != nil {
			return nil, fmt.Errorf("gh: snapshot workflow %s: %w", e.Name(), rerr)
		}

		out = append(out, workflow.File{Name: unseg(e.Name()), Content: b})
	}

	return out, nil
}

// FailedRuns implements Forge.
func (s Snapshot) FailedRuns(_ context.Context, owner, repo, branch string) ([]string, error) {
	p := filepath.Join(seg(owner), seg(repo), "runs", seg(branch)+".json")
	if _, err := s.root.Stat(p); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}

	var out []string
	if err := s.readJSON(p, &out); err != nil {
		return nil, err
	}

	return out, nil
}

// Capture wraps a live Forge and records every successful answer
// in one directory, so one run produces the snapshot both shadow legs then
// replay. Failures are not recorded: a snapshot holds facts, and a
// failed read is not a fact about the subject.
type Capture struct {
	live Forge
	into *captureDir
}

// NewCapture records live into dir. The directory is made by the first
// answer written, so a run that records nothing leaves none: an absent
// recording is refused at replay, where an empty one would replay as a
// world with nothing in it. Close closes it.
func NewCapture(live Forge, dir string) Capture {
	return Capture{live: live, into: &captureDir{path: dir}}
}

// Close closes the recording's directory; a capture that wrote nothing
// has none to close.
func (c Capture) Close() error { return c.into.close() }

// captureDir is the directory a capture writes: made and opened once, by
// the first write, and held for the rest, so that none lands outside
// it, where no replay would read it.
type captureDir struct {
	path string

	mu   sync.Mutex
	root *os.Root
}

// open is the directory, opened, and made first when it is absent.
func (d *captureDir) open() (*os.Root, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.root != nil {
		return d.root, nil
	}

	if err := os.MkdirAll(d.path, dirPerm); err != nil {
		return nil, fmt.Errorf("making the directory: %w", err)
	}

	root, err := os.OpenRoot(d.path)
	if err != nil {
		return nil, fmt.Errorf("opening the directory: %w", err)
	}

	d.root = root

	return root, nil
}

func (d *captureDir) close() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.root == nil {
		return nil
	}

	if err := d.root.Close(); err != nil {
		return fmt.Errorf("gh: capture: %w", err)
	}

	return nil
}

// ListRepos implements RepoLister. Capture wraps a live LISTER here,
// not the Forge: the listing is the one read that is not a Forge read
// (stele#153), so a capture over a forge that cannot list records
// everything else and says so by absence.
func (c Capture) ListRepos(ctx context.Context, org string) ([]Repo, error) {
	lister, ok := c.live.(RepoLister)
	if !ok {
		return nil, errors.New("gh: this forge cannot list an organisation")
	}

	out, err := lister.ListRepos(ctx, org)
	if err != nil {
		return nil, err
	}

	if err := c.writeJSON(filepath.Join(seg(org), "repos.json"), out); err != nil {
		return nil, err
	}

	return out, nil
}

// ReleaseTags implements Forge.
func (c Capture) ReleaseTags(ctx context.Context, owner, repo string) ([]string, error) {
	out, err := c.live.ReleaseTags(ctx, owner, repo)
	if err != nil {
		return nil, err
	}

	if err := c.writeJSON(filepath.Join(seg(owner), seg(repo), "tags.json"), out); err != nil {
		return nil, err
	}

	return out, nil
}

// ReleaseAssets implements Forge.
func (c Capture) ReleaseAssets(ctx context.Context, owner, repo, tag string) ([]ReleaseAsset, error) {
	out, err := c.live.ReleaseAssets(ctx, owner, repo, tag)
	if err != nil {
		return nil, err
	}

	if err := c.writeJSON(filepath.Join(seg(owner), seg(repo), "releases", seg(tag), "assets.json"), out); err != nil {
		return nil, err
	}

	return out, nil
}

// ReleaseDate implements Forge.
func (c Capture) ReleaseDate(ctx context.Context, owner, repo, tag string) (time.Time, error) {
	out, err := c.live.ReleaseDate(ctx, owner, repo, tag)
	if err != nil {
		return time.Time{}, err
	}

	if err := c.writeJSON(filepath.Join(seg(owner), seg(repo), "releases", seg(tag), "published.json"),
		out.Format(time.RFC3339)); err != nil {
		return time.Time{}, err
	}

	return out, nil
}

// Asset implements Forge.
func (c Capture) Asset(ctx context.Context, owner, repo, tag, name string) ([]byte, error) {
	out, err := c.live.Asset(ctx, owner, repo, tag, name)
	if err != nil {
		return nil, err
	}

	dest := filepath.Join(seg(owner), seg(repo), "releases", seg(tag), "assets", seg(name))
	if err := c.writeFile(dest, out); err != nil {
		return nil, err
	}

	return out, nil
}

// AssetHead implements Forge.
func (c Capture) AssetHead(ctx context.Context, owner, repo, tag, name string, n int64) ([]byte, error) {
	out, err := c.live.AssetHead(ctx, owner, repo, tag, name, n)
	if err != nil {
		return nil, err
	}

	if err := c.writeFile(headPath(owner, repo, tag, name, n), out); err != nil {
		return nil, err
	}

	return out, nil
}

// AssetSHA256 implements Forge.
func (c Capture) AssetSHA256(ctx context.Context, owner, repo, tag string, asset ReleaseAsset) (string, error) {
	out, err := c.live.AssetSHA256(ctx, owner, repo, tag, asset)
	if err != nil {
		return "", err
	}

	if err := c.writeJSON(digestPath(owner, repo, tag, asset.Name), out); err != nil {
		return "", err
	}

	return out, nil
}

// FileAt implements Forge. Only presence is recorded; replay treats a
// missing file as the recorded absence.
//
//nolint:gocritic // unnamedResult: value, found, error: the module's absent-answer form
func (c Capture) FileAt(ctx context.Context, owner, repo, path, ref string) ([]byte, bool, error) {
	out, found, err := c.live.FileAt(ctx, owner, repo, path, ref)
	if err != nil || !found {
		return out, found, err
	}

	if werr := c.writeFile(filepath.Join(seg(owner), seg(repo), "files", seg(ref), seg(path)), out); werr != nil {
		return nil, false, werr
	}

	return out, true, nil
}

// Attestations implements Forge.
func (c Capture) Attestations(ctx context.Context, owner, repo, sha256Hex string) ([]jsonx.Raw, error) {
	out, err := c.live.Attestations(ctx, owner, repo, sha256Hex)
	if err != nil {
		return nil, err
	}

	if len(out) == 0 {
		return out, nil // replay reads a missing file as the empty store
	}

	if err := c.writeJSON(filepath.Join(seg(owner), seg(repo), "attestations", sha256Hex+".json"), out); err != nil {
		return nil, err
	}

	return out, nil
}

// PackageVersionDigest implements Forge.
func (c Capture) PackageVersionDigest(ctx context.Context, org, pkg, tag string) (string, error) {
	out, err := c.live.PackageVersionDigest(ctx, org, pkg, tag)
	if err != nil || out == "" {
		return out, err
	}

	if werr := c.writeJSON(filepath.Join(seg(org), "packages", seg(pkg), seg(tag)+".json"), out); werr != nil {
		return "", werr
	}

	return out, nil
}

// Workflows implements Forge.
func (c Capture) Workflows(ctx context.Context, owner, repo string) ([]workflow.File, error) {
	out, err := c.live.Workflows(ctx, owner, repo)
	if err != nil {
		return nil, err
	}

	// Captured under the name the repository knows, not a positional
	// one: the name IS the workflow's identity, so a snapshot that
	// numbers its files replays a tree in which no call can be
	// resolved.
	for _, f := range out {
		if werr := c.writeFile(filepath.Join(seg(owner), seg(repo), "workflows", seg(f.Name)), f.Content); werr != nil {
			return nil, werr
		}
	}

	return out, nil
}

// FailedRuns implements Forge.
func (c Capture) FailedRuns(ctx context.Context, owner, repo, branch string) ([]string, error) {
	out, err := c.live.FailedRuns(ctx, owner, repo, branch)
	if err != nil {
		return nil, err
	}

	if err := c.writeJSON(filepath.Join(seg(owner), seg(repo), "runs", seg(branch)+".json"), out); err != nil {
		return nil, err
	}

	return out, nil
}

func (s Snapshot) readJSON(path string, into any) error {
	b, err := s.readRaw(path)
	if err != nil {
		return err
	}

	decoded, err := jsonx.DecodeBytes[jsonx.Raw](b)
	if err != nil {
		return fmt.Errorf("gh: snapshot %s: %w", path, err)
	}

	if err := decodeInto(*decoded, into); err != nil {
		return fmt.Errorf("gh: snapshot %s: %w", path, err)
	}

	return nil
}

func (c Capture) writeJSON(path string, v any) error {
	raw, err := jsonx.Marshal(v)
	if err != nil {
		return fmt.Errorf("gh: capture %s: %w", path, err)
	}

	return c.writeFile(path, raw)
}

func (c Capture) writeFile(path string, b []byte) error {
	root, err := c.into.open()
	if err != nil {
		return fmt.Errorf("gh: capture %s: %w", path, err)
	}

	if err := root.MkdirAll(filepath.Dir(path), dirPerm); err != nil {
		return fmt.Errorf("gh: capture %s: %w", path, err)
	}

	if err := root.WriteFile(path, b, filePerm); err != nil {
		return fmt.Errorf("gh: capture %s: %w", path, err)
	}

	return nil
}
