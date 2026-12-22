// `derive bump` end to end through the history seam and a real temp
// tree: the derivation decides the version, the mirrors move to it, and
// every refusal a degraded state produces actually fires.

package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// bumpTree writes a canonical single-crate tree and returns its dir.
func bumpTree(t *testing.T, version string) string {
	t.Helper()

	dir := t.TempDir()

	cargo := "[package]\nname = \"demo\"\nversion = \"" + version + "\"\n"
	if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(cargo), 0o600); err != nil {
		t.Fatal(err)
	}

	return dir
}

// bumpHistory is one released version and one feature since it.
func bumpHistory() *stubHistory {
	return &stubHistory{
		tags:       []string{"v0.9.0"},
		commits:    []string{"c1"},
		messages:   map[string]string{"c1": "feat: add a thing"},
		commitTime: "2026-08-18T10:00:00+02:00",
	}
}

// bumpRun is one invocation's observable outcome — a struct rather
// than three bare returns, two of which share a type.
type bumpRun struct {
	code   int
	stdout string
	stderr string
}

func runBump(t *testing.T, dir string, h deriveHistory, extra ...string) bumpRun {
	t.Helper()

	e := newTestEnv(t)
	withHistory(e, h, nil)

	var outBuf, errBuf bytes.Buffer

	args := append([]string{"bump", "--git-dir", dir}, extra...)
	code := runDeriveIn(t, e, args, &outBuf, &errBuf)

	return bumpRun{code: code, stdout: outBuf.String(), stderr: errBuf.String()}
}

func TestBumpRewritesTheMirrors(t *testing.T) {
	dir := bumpTree(t, "0.9.0")

	r := runBump(t, dir, bumpHistory())
	if r.code != exitOK {
		t.Fatalf("bump = %d, stderr: %s", r.code, r.stderr)
	}

	for _, want := range []string{
		"kind=cargo-package", "release=true", "version=0.10.0", "tag=v0.10.0", "files=Cargo.toml",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout misses %q:\n%s", want, r.stdout)
		}
	}

	cargo, err := os.ReadFile(filepath.Join(dir, "Cargo.toml")) //nolint:gosec // a path this test just wrote
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(cargo), "version = \"0.10.0\"") {
		t.Errorf("the mirror did not move:\n%s", cargo)
	}
}

func TestBumpNothingToRelease(t *testing.T) {
	dir := bumpTree(t, "0.9.0")
	h := bumpHistory()
	h.messages = map[string]string{"c1": "chore: tidy"}

	r := runBump(t, dir, h)
	if r.code != exitOK || !strings.Contains(r.stdout, "release=false") {
		t.Fatalf("bump = %d, want release=false:\n%s", r.code, r.stdout)
	}

	cargo, err := os.ReadFile(filepath.Join(dir, "Cargo.toml")) //nolint:gosec // a path this test just wrote
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(cargo), "version = \"0.9.0\"") {
		t.Errorf("a no-release run touched the mirrors:\n%s", cargo)
	}
}

func TestBumpNoMirrors(t *testing.T) {
	r := runBump(t, t.TempDir(), bumpHistory())
	if r.code != exitOK {
		t.Fatalf("bump = %d, stderr: %s", r.code, r.stderr)
	}

	for _, want := range []string{"kind=none", "release=true", "version=0.10.0", "files=\n"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout misses %q:\n%s", want, r.stdout)
		}
	}
}

// Every mirror must carry the last release or the one being cut;
// anything else is drift and refuses, and a re-run stays safe.
func TestBumpDriftAndRerun(t *testing.T) {
	t.Run("a drifted mirror refuses", func(t *testing.T) {
		dir := bumpTree(t, "0.4.7")

		r := runBump(t, dir, bumpHistory())
		if r.code != exitRefused || !strings.Contains(r.stderr, `mirrors carry Cargo.toml package.version = "0.4.7"`) {
			t.Fatalf("bump = %d, stderr: %s", r.code, r.stderr)
		}
	})

	t.Run("a re-run is idempotent", func(t *testing.T) {
		dir := bumpTree(t, "0.10.0") // the first run already moved it

		r := runBump(t, dir, bumpHistory())
		if r.code != exitOK || !strings.Contains(r.stdout, "version=0.10.0") {
			t.Fatalf("bump = %d, stderr: %s", r.code, r.stderr)
		}
	})

	t.Run("one drifted mirror among several refuses", func(t *testing.T) {
		dir := bumpTree(t, "0.9.0")
		citation := "version: 0.8.0\ndate-released: 2026-01-01\n"

		if err := os.WriteFile(filepath.Join(dir, "CITATION.cff"), []byte(citation), 0o600); err != nil {
			t.Fatal(err)
		}

		r := runBump(t, dir, bumpHistory())
		if r.code != exitRefused || !strings.Contains(r.stderr, `mirrors carry CITATION.cff version = "0.8.0"`) {
			t.Fatalf("bump = %d, stderr: %s", r.code, r.stderr)
		}
	})
}

func TestBumpCitationDate(t *testing.T) {
	dir := bumpTree(t, "0.9.0")
	citation := "version: 0.9.0\ndate-released: 2026-01-01\n"

	if err := os.WriteFile(filepath.Join(dir, "CITATION.cff"), []byte(citation), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("defaults to the committer date, normalised to UTC", func(t *testing.T) {
		r := runBump(t, dir, bumpHistory())
		if r.code != exitOK {
			t.Fatalf("bump = %d, stderr: %s", r.code, r.stderr)
		}

		got, err := os.ReadFile(filepath.Join(dir, "CITATION.cff")) //nolint:gosec // a path this test just wrote
		if err != nil {
			t.Fatal(err)
		}

		// 10:00+02:00 is 08:00Z — same calendar day here, and the point
		// is that the date came from the ref, not a clock.
		want := "version: 0.10.0\ndate-released: 2026-08-18\n"
		if string(got) != want {
			t.Errorf("CITATION.cff = %q, want %q", got, want)
		}
	})

	t.Run("--date overrides", func(t *testing.T) {
		r := runBump(t, dir, bumpHistory(), "--date", "2026-12-01")
		if r.code != exitOK {
			t.Fatalf("bump = %d, stderr: %s", r.code, r.stderr)
		}

		got, err := os.ReadFile(filepath.Join(dir, "CITATION.cff")) //nolint:gosec // a path this test just wrote
		if err != nil {
			t.Fatal(err)
		}

		if !strings.Contains(string(got), "date-released: 2026-12-01") {
			t.Errorf("CITATION.cff = %q", got)
		}
	})
}

func TestBumpCheck(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
		hist    *stubHistory
		code    int
		out     string
	}{
		{
			name: "mirrors at the released version pass", version: "0.9.0",
			hist: bumpHistory(), code: exitOK, out: "check=ok",
		},
		{
			name: "a drifted mirror fails", version: "0.8.0",
			hist: bumpHistory(), code: exitRefused, out: "",
		},
		{
			name: "no release yet checks agreement only", version: "0.1.0",
			hist: &stubHistory{commitTime: "2026-08-18T10:00:00Z"}, code: exitOK, out: "check=agreement-only",
		},
		{
			// The release-being-cut window (stele#115): the Release PR
			// branch, and the merged release commit before its tag.
			name: "mirrors at the release being cut are pending, not drift", version: "0.10.0",
			hist: bumpHistory(), code: exitOK, out: "check=pending",
		},
		{
			name: "mirrors ahead of a range that releases nothing fail", version: "0.10.0",
			hist: &stubHistory{
				tags: []string{"v0.9.0"}, commits: []string{"c1"},
				messages: map[string]string{"c1": "chore: tidy"}, commitTime: "2026-08-18T10:00:00Z",
			},
			code: exitRefused, out: "",
		},
		{
			name: "mirrors at a version neither released nor derivable fail", version: "0.11.0",
			hist: bumpHistory(), code: exitRefused, out: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := bumpTree(t, tc.version)

			r := runBump(t, dir, tc.hist, "--check")
			if r.code != tc.code {
				t.Fatalf("bump --check = %d, want %d (stderr: %s)", r.code, tc.code, r.stderr)
			}

			if tc.out != "" && !strings.Contains(r.stdout, tc.out) {
				t.Errorf("stdout misses %q:\n%s", tc.out, r.stdout)
			}

			// Check mode never writes.
			cargo, err := os.ReadFile(filepath.Join(dir, "Cargo.toml")) //nolint:gosec // a path this test just wrote
			if err != nil {
				t.Fatal(err)
			}

			if !strings.Contains(string(cargo), "version = \""+tc.version+"\"") {
				t.Errorf("check mode moved a mirror:\n%s", cargo)
			}
		})
	}

	t.Run("no mirrors is its own stated outcome", func(t *testing.T) {
		r := runBump(t, t.TempDir(), bumpHistory(), "--check")
		if r.code != exitOK || !strings.Contains(r.stdout, "check=no-mirrors") {
			t.Fatalf("bump --check = %d, stdout:\n%s\nstderr: %s", r.code, r.stdout, r.stderr)
		}
	})
}

func TestBumpRefusesADetectError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte("[package\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	r := runBump(t, dir, bumpHistory())
	if r.code != exitRefused || !strings.Contains(r.stderr, "parsing") {
		t.Fatalf("bump = %d, stderr: %s", r.code, r.stderr)
	}
}

// TestBumpRefusesABrokenDerivation: the mirrors are written by the code
// that derived the number, so a derivation that failed writes nothing —
// the version never reaches a mirror without a derivation behind it.
func TestBumpRefusesABrokenDerivation(t *testing.T) {
	hist := bumpHistory()
	hist.tagsErr = errors.New("git said no")

	r := runBump(t, bumpTree(t, "0.9.0"), hist)
	if r.code != exitRefused || !strings.Contains(r.stderr, "git said no") {
		t.Fatalf("bump = %d, stderr: %s", r.code, r.stderr)
	}
}

// TestBumpRefusesAnUndatableRelease: the citation date is the release's
// own commit date, never a wall clock, so a history that cannot supply
// one has no date to write.
func TestBumpRefusesAnUndatableRelease(t *testing.T) {
	dir := write2(t, map[string]string{
		"Cargo.toml":   "[package]\nname = \"demo\"\nversion = \"0.9.0\"\n",
		"CITATION.cff": "cff-version: 1.2.0\ntitle: demo\nversion: 0.9.0\ndate-released: 2026-01-01\n",
	})

	hist := bumpHistory()
	hist.timeErr = errors.New("no committer date")

	r := runBump(t, dir, hist)
	if r.code != exitRefused || !strings.Contains(r.stderr, "no committer date") {
		t.Fatalf("bump = %d, stderr: %s", r.code, r.stderr)
	}
}

// TestBumpCarriesTheRewriteRefusal: the mirror set's read-back guard is
// the last thing between a derivation and the filesystem, and its
// refusal must reach the caller rather than a partial rewrite.
func TestBumpCarriesTheRewriteRefusal(t *testing.T) {
	dir := write2(t, map[string]string{
		"Cargo.toml":   "[package]\nname = \"demo\"\nversion = \"0.9.0\"\n",
		"CITATION.cff": "cff-version: 1.2.0\ntitle: demo\nversion: 0.9.0\ndate-released: 2026-01-01\n",
	})

	// A date that would not sit in the slot measured for it: the
	// rewrite refuses at the read-back and nothing is written.
	r := runBump(t, dir, bumpHistory(), "--date", "2026-01-01 # comment")
	if r.code != exitRefused || !strings.Contains(r.stderr, "reads back") {
		t.Fatalf("bump = %d, stderr: %s", r.code, r.stderr)
	}

	cargo, err := os.ReadFile(filepath.Join(dir, "Cargo.toml")) //nolint:gosec // a path this test just wrote
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(cargo), `version = "0.9.0"`) {
		t.Fatalf("a mirror moved despite the refusal:\n%s", cargo)
	}
}

// TestBumpCheckBeforeAnyReleaseRefusesDisagreement: with no released
// version the only checkable fact is that the mirrors agree with each
// other, so mirrors that do not must fail there — the agreement-only
// outcome is not a pass for everything.
func TestBumpCheckBeforeAnyReleaseRefusesDisagreement(t *testing.T) {
	dir := write2(t, map[string]string{
		"Cargo.toml":   "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
		"CITATION.cff": "cff-version: 1.2.0\ntitle: demo\nversion: 0.2.0\ndate-released: 2026-01-01\n",
	})

	r := runBump(t, dir, &stubHistory{commitTime: "2026-08-18T10:00:00Z"}, "--check")
	if r.code != exitRefused {
		t.Fatalf("bump --check = %d, want the disagreement refusal (stderr: %s)", r.code, r.stderr)
	}
}

// write2 lays out a multi-file tree for the rows above.
func write2(t *testing.T, files map[string]string) string {
	t.Helper()

	dir := t.TempDir()

	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("writing %s: %v", name, err)
		}
	}

	return dir
}

// A declared version reaches the mirrors by the existing path: bump
// takes the same decision `derive version` reported, so the number is
// never spelled a second time on its way to disk (stele#146).
func TestBumpWritesADeclaredVersion(t *testing.T) {
	dir := bumpTree(t, "0.9.0")

	r := runBump(t, dir, bumpHistory(), "--release-as", "1.0.0")
	if r.code != exitOK {
		t.Fatalf("bump = %d, stderr: %s", r.code, r.stderr)
	}

	for _, want := range []string{"release=true", "version=1.0.0", "tag=v1.0.0", "files=Cargo.toml"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout misses %q:\n%s", want, r.stdout)
		}
	}

	cargo, err := os.ReadFile(filepath.Join(dir, "Cargo.toml")) //nolint:gosec // a path this test just wrote
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(cargo), "version = \"1.0.0\"") {
		t.Errorf("the mirror did not move to the declared version:\n%s", cargo)
	}
}

// The drift gate reads the same declaration: mirrors already carrying
// the declared version are the release being cut, not drift. Without
// this the tree that `derive bump --release-as` just wrote would fail
// the very check that runs after it.
func TestBumpCheckAcceptsADeclaredPendingVersion(t *testing.T) {
	dir := bumpTree(t, "1.0.0")

	r := runBump(t, dir, bumpHistory(), "--release-as", "1.0.0", "--check")
	if r.code != exitOK {
		t.Fatalf("bump --check = %d, stderr: %s", r.code, r.stderr)
	}

	if !strings.Contains(r.stdout, "check=pending") {
		t.Errorf("stdout misses check=pending:\n%s", r.stdout)
	}
}

// A declaration the judgment refuses stops before the mirrors: the
// tree a refused run leaves must be the tree it found.
func TestBumpRefusedDeclarationWritesNothing(t *testing.T) {
	dir := bumpTree(t, "0.9.0")

	r := runBump(t, dir, bumpHistory(), "--release-as", "0.8.0")
	if r.code != exitRefused {
		t.Fatalf("bump = %d, want %d:\n%s", r.code, exitRefused, r.stdout)
	}

	cargo, err := os.ReadFile(filepath.Join(dir, "Cargo.toml")) //nolint:gosec // a path this test just wrote
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(cargo), "version = \"0.9.0\"") {
		t.Errorf("a refused declaration moved the mirrors:\n%s", cargo)
	}
}

// mirrors is a tree's two version mirrors, each at its own version.
func mirrors(cargo, citation, date string) map[string]string {
	return map[string]string{
		"Cargo.toml":   "[package]\nname = \"demo\"\nversion = \"" + cargo + "\"\n",
		"CITATION.cff": "version: " + citation + "\ndate-released: " + date + "\n",
	}
}

// wantFiles holds the files of the tree at dir to their exact contents.
func wantFiles(t *testing.T, dir string, want map[string]string) {
	t.Helper()

	for name, content := range want {
		if got := readFile(t, filepath.Join(dir, name)); got != content {
			t.Errorf("%s = %q, want %q", name, got, content)
		}
	}
}

// TestBumpFinishesAnInterruptedRewrite: some mirrors at the last
// release and the rest at the one being cut is what an interrupted
// rewrite leaves, so running it again completes it. A third version is
// not that rewrite's work, and a check still judges agreement.
func TestBumpFinishesAnInterruptedRewrite(t *testing.T) {
	unreleased := bumpHistory()
	unreleased.tags = nil

	for _, tt := range []struct {
		name            string
		cargo, citation string
		hist            *stubHistory
		args            []string
		// stdout is what a completed run reports; stderr is what a
		// refused one says, and a refused run leaves the tree alone.
		stdout, stderr string
	}{
		{
			name:  "the last release and the next",
			cargo: "0.9.0", citation: "0.10.0", hist: bumpHistory(),
			stdout: "version=0.10.0\ntag=v0.10.0\nfiles=CITATION.cff Cargo.toml\n",
		},
		{
			name:  "before a first release, one common version and the next",
			cargo: "0.0.1", citation: "0.1.0", hist: unreleased,
			stdout: "version=0.1.0\ntag=v0.1.0\nfiles=CITATION.cff Cargo.toml\n",
		},
		{
			name:  "a third version",
			cargo: "0.10.0", citation: "0.4.7", hist: bumpHistory(),
			stderr: `mirrors carry CITATION.cff version = "0.4.7" but the last release is 0.9.0; ` +
				"a mirror that moved on its own is evidence, not something to overwrite",
		},
		{
			name:  "--check on the interrupted tree",
			cargo: "0.9.0", citation: "0.10.0", hist: bumpHistory(), args: []string{"--check"},
			stderr: `mirrors do not carry "0.9.0": CITATION.cff version = "0.10.0"`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			want := mirrors(tt.cargo, tt.citation, "2026-01-01")
			dir := write2(t, want)
			code := exitRefused

			if tt.stderr == "" {
				want = mirrors(tt.citation, tt.citation, "2026-08-18")
				code = exitOK
			}

			r := runBump(t, dir, tt.hist, tt.args...)
			if r.code != code || !strings.Contains(r.stdout, tt.stdout) || !strings.Contains(r.stderr, tt.stderr) {
				t.Errorf("bump = %d, want %d\nstdout: %s\nstderr: %s", r.code, code, r.stdout, r.stderr)
			}

			wantFiles(t, dir, want)
		})
	}
}
