// `derive facts` at the command surface: the archetype guards, the
// licence precedence and its fallback, and the one property the bash
// got wrong often enough to comment on — that the instant comes from
// the RELEASED checkout rather than wherever the process happens to
// be standing.

package derivecmd

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
)

// factsStub answers the two reads the facts resolver makes.
type factsStub struct {
	tip     string
	tipErr  error
	stamp   string
	timeErr error
	asked   []string
}

func (s *factsStub) Tip(_ context.Context, ref string) (string, error) {
	s.asked = append(s.asked, "tip:"+ref)

	return s.tip, s.tipErr
}

func (s *factsStub) CommitTime(_ context.Context, rev string) (string, error) {
	s.asked = append(s.asked, "time:"+rev)

	return s.stamp, s.timeErr
}

// withFactsHistory hands e a scripted released checkout and records
// which directory was opened.
func withFactsHistory(e *deriveEnv, h *factsStub, openErr error) *string {
	opened := new(string)

	e.openFactsGit = func(_ context.Context, dir string) (factsHistory, error) {
		*opened = dir

		if openErr != nil {
			return nil, openErr
		}

		return h, nil
	}

	return opened
}

const forge = "https://github.com"

const factsRev = "aaaabbbbccccddddeeeeffff0000111122223333"

func goodFactsStub() *factsStub {
	return &factsStub{tip: factsRev, stamp: "2026-08-18T09:30:00+01:00"}
}

// withMeta points e's metadata client at a local server. Without it a
// test that supplies no --description reaches the real forge, which
// is both slow and a test whose result depends on a token.
func withMeta(t *testing.T, e *deriveEnv, licence, description string) {
	t.Helper()

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/acme/widget/license", func(w http.ResponseWriter, _ *http.Request) {
		if licence == "" {
			w.WriteHeader(http.StatusNotFound)

			return
		}

		if _, err := w.Write([]byte(`{"license": {"spdx_id": "` + licence + `"}}`)); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc("/repos/acme/widget", func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write([]byte(`{"description": "` + description + `"}`)); err != nil {
			t.Error(err)
		}
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	e.newMetaClient = func(string) *gh.Client {
		return &gh.Client{Base: srv.URL, Download: srv.URL, HTTP: srv.Client()}
	}
}

// cargoTree writes a Cargo.toml declaring the given fields.
func cargoTree(t *testing.T, body string) string {
	t.Helper()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return dir
}

// The whole fact set, from a manifest-declaring tree. No forge read
// happens on this path, so the server withMeta scripts holds nothing.
func TestDeriveFactsFromTheManifest(t *testing.T) {
	history := goodFactsStub()
	e := newDeriveTestEnv(t)
	opened := withFactsHistory(e, history, nil)
	withMeta(t, e, "", "")

	tree := cargoTree(t, `[workspace.package]
license = "Apache-2.0"
repository = "https://github.com/acme/widget"
`)

	var stdout, stderr bytes.Buffer

	args := []string{
		"facts", "--archetype", "versioned", "--version", "1.2.3",
		"--repo", "acme/widget",
		"--server-url", forge, "--git-dir", tree, "--description", "a widget",
	}
	if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got, stderr.String())
	}

	out := stdout.String()

	for _, want := range []string{
		`"org.opencontainers.image.source":"https://github.com/acme/widget"`,
		`"org.opencontainers.image.revision":"` + factsRev + `"`,
		`"org.opencontainers.image.version":"1.2.3"`,
		`"org.opencontainers.image.licenses":"Apache-2.0"`,
		`"org.opencontainers.image.title":"widget"`,
		`"org.opencontainers.image.description":"a widget"`,
		// 09:30+01:00 is 08:30Z. The annotation is normalised, so the
		// committer's own offset never dates the release differently
		// from the rest of the world.
		`"org.opencontainers.image.created":"2026-08-18T08:30:00Z"`,
		"epoch=1787041800",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %s:\n%s", want, out)
		}
	}

	// The instant is read from the checkout the caller NAMED, and from
	// the resolved revision rather than the caller's ref — the two
	// facts describe one commit by construction.
	if *opened != tree {
		t.Errorf("opened %q, want the named checkout %q", *opened, tree)
	}

	if strings.Join(history.asked, ",") != "tip:HEAD,time:"+factsRev {
		t.Errorf("history reads = %v, want the tip then that revision's time", history.asked)
	}
}

// A continuous release renders no version key at all.
func TestDeriveFactsContinuous(t *testing.T) {
	e := newDeriveTestEnv(t)
	withFactsHistory(e, goodFactsStub(), nil)
	withMeta(t, e, "", "")

	tree := cargoTree(t, "[package]\nlicense = \"MIT\"\n")

	var stdout, stderr bytes.Buffer

	args := []string{
		"facts", "--archetype", "continuous", "--repo", "acme/widget",
		"--server-url", forge, "--git-dir", tree,
	}
	if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got, stderr.String())
	}

	if strings.Contains(stdout.String(), "image.version") {
		t.Fatalf("a continuous release rendered a version:\n%s", stdout.String())
	}
}

// [workspace.package] wins over [package] — Cargo's own inheritance
// order, so a member resolving `license.workspace = true` gets the
// same answer stele does.
func TestDeriveFactsLicencePrecedence(t *testing.T) {
	e := newDeriveTestEnv(t)
	withFactsHistory(e, goodFactsStub(), nil)
	withMeta(t, e, "", "")

	tree := cargoTree(t, `[package]
license = "MIT"

[workspace.package]
license = "Apache-2.0"
`)

	var stdout, stderr bytes.Buffer

	args := []string{
		"facts", "--archetype", "continuous", "--repo", "acme/widget",
		"--server-url", forge, "--git-dir", tree,
	}
	if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got, stderr.String())
	}

	if !strings.Contains(stdout.String(), `"Apache-2.0"`) {
		t.Fatalf("the workspace declaration lost to the package one:\n%s", stdout.String())
	}
}

func TestDeriveFactsRefusals(t *testing.T) {
	tests := []struct {
		name    string
		history *factsStub
		openErr error
		tree    func(*testing.T) string
		want    string
	}{
		{
			name:    "a checkout that cannot be opened",
			history: goodFactsStub(),
			openErr: errors.New("not a repository"),
			want:    "not a repository",
		},
		{
			name:    "a ref that resolves to nothing",
			history: &factsStub{tipErr: errors.New("unknown revision")},
			want:    "unknown revision",
		},
		{
			name:    "a commit with no readable date",
			history: &factsStub{tip: factsRev, stamp: "the other day"},
			want:    "no usable commit date",
		},
		{
			name:    "a manifest declaring a licence that is not SPDX",
			history: goodFactsStub(),
			tree:    func(t *testing.T) string { t.Helper(); return cargoTree(t, "[package]\nlicense = \"MIT/X11\"\n") },
			want:    "not a valid SPDX expression",
		},
		{
			name:    "a manifest whose repository went stale after a transfer",
			history: goodFactsStub(),
			tree: func(t *testing.T) string {
				t.Helper()

				return cargoTree(t, "[package]\nlicense = \"MIT\"\nrepository = \"https://github.com/old/widget\"\n")
			},
			want: "update the repository field",
		},
		{
			name:    "a manifest that is not TOML",
			history: goodFactsStub(),
			tree:    func(t *testing.T) string { t.Helper(); return cargoTree(t, "this is = = not toml") },
			want:    "Cargo.toml",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newDeriveTestEnv(t)
			withFactsHistory(e, tt.history, tt.openErr)
			withMeta(t, e, "", "")

			dir := cargoTree(t, "[package]\nlicense = \"MIT\"\n")
			if tt.tree != nil {
				dir = tt.tree(t)
			}

			var stdout, stderr bytes.Buffer

			args := []string{
				"facts", "--archetype", "continuous", "--repo", "acme/widget",
				"--server-url", forge, "--git-dir", dir,
			}
			if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitRefused {
				t.Fatalf("derive = %d, want %d (stderr: %s)", got, command.ExitRefused, stderr.String())
			}

			if !strings.Contains(stderr.String(), tt.want) {
				t.Fatalf("stderr = %q, want it to mention %q", stderr.String(), tt.want)
			}
		})
	}
}

// --tree separates the checkout that DATES the release from the one
// that DECLARES its licence. They are the same tree in every current
// caller, but the bash conflated them with cwd and stamped a canon
// commit's timestamp onto every extension image once.
func TestDeriveFactsSeparatesDateFromDeclaration(t *testing.T) {
	e := newDeriveTestEnv(t)
	opened := withFactsHistory(e, goodFactsStub(), nil)
	withMeta(t, e, "", "")

	dated := t.TempDir()
	declaring := cargoTree(t, "[package]\nlicense = \"MIT\"\n")

	var stdout, stderr bytes.Buffer

	args := []string{
		"facts", "--archetype", "continuous", "--repo", "acme/widget",
		"--server-url", forge,
		"--git-dir", dated, "--tree", declaring,
	}
	if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got, stderr.String())
	}

	if *opened != dated {
		t.Errorf("dated the release from %q, want %q", *opened, dated)
	}

	if !strings.Contains(stdout.String(), `"MIT"`) {
		t.Errorf("did not read the licence from --tree:\n%s", stdout.String())
	}
}

// A tree with no manifest falls back to the forge's own detection.
// The two tiers are deliberately not cross-checked: the manifest is
// the author's declaration, the forge's is a heuristic reading of one
// file that flattens a disjunction to a single id, so a mismatch
// between them would mean nothing.
func TestDeriveFactsFallsBackToTheForge(t *testing.T) {
	e := newDeriveTestEnv(t)
	withFactsHistory(e, goodFactsStub(), nil)
	withMeta(t, e, "Apache-2.0", "from the forge")

	var stdout, stderr bytes.Buffer

	// t.TempDir() has no Cargo.toml, which is the manifest-less shape.
	args := []string{
		"facts", "--archetype", "continuous", "--repo", "acme/widget",
		"--server-url", forge, "--git-dir", t.TempDir(),
	}
	if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got, stderr.String())
	}

	for _, want := range []string{`"org.opencontainers.image.licenses":"Apache-2.0"`, `"from the forge"`} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("stdout lacks %s:\n%s", want, stdout.String())
		}
	}
}

// reuseTree writes a REUSE.toml annotating the whole tree with the
// given licences, one annotation each.
func reuseTree(t *testing.T, licences ...string) string {
	t.Helper()

	var body strings.Builder

	body.WriteString("version = 1\n")

	for _, l := range licences {
		body.WriteString("\n[[annotations]]\npath = \"**\"\nSPDX-License-Identifier = \"" + l + "\"\n")
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "REUSE.toml"), []byte(body.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	return dir
}

// A manifest-less tree that declares its licence in REUSE.toml is
// published under that declaration, not under the forge's reading of
// the licence file — which for the GNU family is an identifier that
// cannot say whether later versions apply.
func TestDeriveFactsLicenceFromReuse(t *testing.T) {
	cases := []struct {
		name string
		tree func(t *testing.T) string
		want string
	}{
		{
			name: "REUSE.toml outranks the forge",
			tree: func(t *testing.T) string { t.Helper(); return reuseTree(t, "AGPL-3.0-only") },
			want: "AGPL-3.0-only",
		},
		{
			name: "the manifest outranks REUSE.toml",
			tree: func(t *testing.T) string {
				t.Helper()

				dir := reuseTree(t, "AGPL-3.0-only")
				if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"),
					[]byte("[package]\nlicense = \"MIT\"\n"), 0o600); err != nil {
					t.Fatal(err)
				}

				return dir
			},
			want: "MIT",
		},
		{
			name: "a REUSE.toml declaring two licences leaves it to the forge",
			tree: func(t *testing.T) string { t.Helper(); return reuseTree(t, "MIT", "0BSD") },
			want: "Apache-2.0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newDeriveTestEnv(t)
			withFactsHistory(e, goodFactsStub(), nil)
			withMeta(t, e, "Apache-2.0", "from the forge")

			var stdout, stderr bytes.Buffer

			args := []string{
				"facts", "--archetype", "continuous", "--repo", "acme/widget",
				"--server-url", forge, "--git-dir", tc.tree(t),
			}
			if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitOK {
				t.Fatalf("derive = %d (stderr: %s)", got, stderr.String())
			}

			want := `"org.opencontainers.image.licenses":"` + tc.want + `"`
			if !strings.Contains(stdout.String(), want) {
				t.Fatalf("stdout lacks %s:\n%s", want, stdout.String())
			}
		})
	}
}

// An unreadable REUSE.toml refuses the run rather than falling through
// to the forge the file exists to overrule.
func TestDeriveFactsRefusesAnUnreadableReuse(t *testing.T) {
	e := newDeriveTestEnv(t)
	withFactsHistory(e, goodFactsStub(), nil)
	withMeta(t, e, "Apache-2.0", "")

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "REUSE.toml"), []byte("[[annotations\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	args := []string{
		"facts", "--archetype", "continuous", "--repo", "acme/widget",
		"--server-url", forge, "--git-dir", dir,
	}
	if got := runDeriveIn(t, e, args, &stdout, &stderr); got == command.ExitOK {
		t.Fatalf("deriveCmd accepted an unreadable REUSE.toml:\n%s", stdout.String())
	}

	if !strings.Contains(stderr.String(), "not readable as TOML") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

// A tree declaring nothing, with a forge that detects nothing, has no
// derivable licence — refused rather than published empty.
func TestDeriveFactsNoDerivableLicence(t *testing.T) {
	e := newDeriveTestEnv(t)
	withFactsHistory(e, goodFactsStub(), nil)
	withMeta(t, e, "", "")

	var stdout, stderr bytes.Buffer

	args := []string{
		"facts", "--archetype", "continuous", "--repo", "acme/widget",
		"--server-url", forge, "--git-dir", t.TempDir(),
	}
	if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitRefused {
		t.Fatalf("derive = %d, want %d", got, command.ExitRefused)
	}

	want := "derive facts: no derivable licence: the tree declares none and the forge detects nothing usable at " +
		factsRev + "\n"
	if stderr.String() != want {
		t.Fatalf("stderr = %q, want %q", stderr.String(), want)
	}
}

// --no-description is the air-gapped spelling: the annotation is
// omitted and the forge is never asked. The client fails the test if
// touched, so "never" is proven rather than assumed.
func TestDeriveFactsNoDescriptionNeverAsksTheForge(t *testing.T) {
	e := newDeriveTestEnv(t)
	withFactsHistory(e, goodFactsStub(), nil)

	e.newMetaClient = func(string) *gh.Client {
		t.Error("the forge was asked for a description the caller refused")

		return gh.NewForServer(forge, "")
	}

	tree := cargoTree(t, "[package]\nlicense = \"MIT\"\n")

	var stdout, stderr bytes.Buffer

	args := []string{
		"facts", "--archetype", "continuous", "--repo", "acme/widget",
		"--server-url", forge, "--git-dir", tree, "--no-description",
	}
	if got := runDeriveIn(t, e, args, &stdout, &stderr); got != command.ExitOK {
		t.Fatalf("derive = %d (stderr: %s)", got, stderr.String())
	}

	if strings.Contains(stdout.String(), "image.description") {
		t.Errorf("a refused description was rendered:\n%s", stdout.String())
	}
}

// TestDeriveFactsSaysWhyItRefuses: a read that failed ends the run with
// its own words.
func TestDeriveFactsSaysWhyItRefuses(t *testing.T) {
	t.Parallel()

	const refused = ": HTTP 403: gh: the credential cannot read this"

	manifest := "[package]\nlicense = \"MIT\"\n"
	undated := goodFactsStub()
	undated.timeErr = errors.New("git said no")

	for _, tt := range []struct {
		name    string
		history *factsStub
		tree    string
		want    string
	}{
		{"no date", undated, cargoTree(t, manifest), "git said no"},
		{
			"a REUSE.toml that will not read", goodFactsStub(), brokenReuse(t),
			"manifest: REUSE.toml is not readable as TOML: toml: expected ']]' to close array table name",
		},
		{
			"no description to read", goodFactsStub(), cargoTree(t, manifest),
			"derive facts: gh: /repos/acme/widget" + refused,
		},
		{
			"no licence to read", goodFactsStub(), t.TempDir(),
			"derive facts: gh: /repos/acme/widget/license?ref=" + factsRev + refused,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			}))
			t.Cleanup(srv.Close)

			e := newDeriveTestEnv(t)
			withFactsHistory(e, tt.history, nil)
			e.newMetaClient = func(string) *gh.Client {
				return &gh.Client{Base: srv.URL, Download: srv.URL, HTTP: srv.Client()}
			}

			got := e.ran(t, []string{
				"derive", "facts", "--archetype", "continuous", "--repo", "acme/widget", "--server-url", forge,
				"--git-dir", tt.tree,
			})
			got.Stderr = strings.NewReplacer(tt.tree, "TREE", srv.URL, "FORGE").Replace(got.Stderr)

			if got.Code != command.ExitRefused || got.Stderr != tt.want+"\n" {
				t.Errorf("%+v, want exit %d and %q", got, command.ExitRefused, tt.want)
			}
		})
	}
}

// TestDeriveFactsReadsNothingPastABrokenManifest: a manifest that does
// not parse is refused before any other declaration is taken for it.
func TestDeriveFactsReadsNothingPastABrokenManifest(t *testing.T) {
	t.Parallel()

	tree := reuseTree(t, "Apache-2.0")
	write(t, filepath.Join(tree, "Cargo.toml"), "this is = = not toml")

	e := newDeriveTestEnv(t)
	withFactsHistory(e, goodFactsStub(), nil)

	got := e.ran(t, []string{
		"derive", "facts", "--archetype", "continuous", "--repo", "acme/widget", "--server-url", forge, "--git-dir", tree,
	})
	if got.Code != command.ExitRefused || got.Stdout != "" || !strings.Contains(got.Stderr, "Cargo.toml") {
		t.Errorf("%+v, want exit %d naming the manifest and nothing taken from REUSE.toml", got, command.ExitRefused)
	}
}

// brokenReuse is a tree whose REUSE.toml does not parse.
func brokenReuse(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	write(t, filepath.Join(dir, "REUSE.toml"), "[[annotations\n")

	return dir
}
