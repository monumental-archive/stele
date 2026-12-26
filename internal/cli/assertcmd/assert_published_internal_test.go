// `assert published` end to end through Run: every refusal of the
// input before a store is asked (usage, exit 2, the message asserted),
// the judgment's three exits, the manifest written only on PASS, the
// rehearsal, and the broken streams. The stores are scripted; the waiting
// rule itself is internal/published's table.

package assertcmd

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/published"
)

const (
	pubA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	pubB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// pubStores scripts what each URL serves; an unscripted URL is a store
// that would not answer. Every ask is recorded.
type pubStores struct {
	served map[string]string
	asked  []string
}

func (s *pubStores) Fetch(_ context.Context, name, url string) (string, error) {
	s.asked = append(s.asked, url)

	if d, ok := s.served[url]; ok {
		return d, nil
	}

	return "", fmt.Errorf("%s: not served after 10 minutes", name)
}

// serve hands the environment's commands scripted stores.
func (s *pubStores) serve(e *assertEnv) {
	e.newPublishedFetcher = func() assert.BytesFetcher { return s }
}

// pubFixture writes a policy, a subjects manifest and an images file.
type pubFixture struct {
	dir, policy, bare, subjects, images string
}

func newPubFixture(t *testing.T) *pubFixture {
	t.Helper()

	dir := t.TempDir()
	evidence := `"evidence": {"sbomSuffix": ".spdx.json", "checksums": "c.txt",
	  "umbrellaBundle": "u.jsonl", "manifestAsset": "m.json", "classes": {"a": {"bundles": ["b"]}}}`

	f := &pubFixture{
		dir:      dir,
		policy:   filepath.Join(dir, "policy.json"),
		bare:     filepath.Join(dir, "bare.json"),
		subjects: filepath.Join(dir, "subjects.sha256"),
		images:   filepath.Join(dir, "images.json"),
	}

	clitest.WriteTree(t, dir, map[string]string{
		"policy.json": `{` + clitest.MinimalMembers + `, ` + evidence + `, "published": {"registries": [
		  {"extension": ".crate", "coordinate": "file",
		   "url": "https://crates.example/crates/{name}/{name}-{version}.crate"},
		  {"extension": ".tgz", "coordinate": "declared",
		   "url": "https://npm.example/{name}/-/{basename}-{version}.tgz"}]}}`,
		"bare.json":       `{` + clitest.MinimalMembers + `, ` + evidence + `}`,
		"subjects.sha256": pubA + "  widget-1.0.0.crate\n" + pubB + "  acme-widget-1.0.0.tgz\n",
		"images.json":     `[{"image": "ghcr.io/acme/widget", "tag": "1.0.0", "digest": "sha256:` + pubA + `"}]`,
		"empty.sha256":    "",
		"junk.sha256":     "not a record\n",
		"asset.sha256":    pubA + "  widget-linux.tar.gz\n",
		"bad-images.json": `{"image": "x"}`,
		"debt.txt":        "this is not a debt line\n",
	})

	return f
}

func (f *pubFixture) path(name string) string { return filepath.Join(f.dir, name) }

// liveStores serves the fixture's two files as built.
func liveStores() *pubStores {
	return &pubStores{served: map[string]string{
		"https://crates.example/crates/widget/widget-1.0.0.crate": pubA,
		"https://npm.example/@acme/widget/-/widget-1.0.0.tgz":     pubB,
	}}
}

// runPublished runs `stele assert published` in e with the arguments.
func runPublished(t *testing.T, e *assertEnv, args ...string) clitest.Ran {
	t.Helper()

	return e.ran(t, append([]string{"assert", "published"}, args...))
}

func TestAssertPublishedInputRefusals(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	f := newPubFixture(t)
	stores := liveStores()
	stores.serve(e)

	base := []string{"--policy", f.policy, "--repo", "acme/widget"}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no policy", []string{"--repo", "acme/widget", "--subjects", f.subjects}, "--policy is required"},
		{"no repo", []string{"--policy", f.policy, "--subjects", f.subjects}, "--repo must be owner/name"},
		{"a mode that is neither", with("--mode", "both", "--subjects", f.subjects), "--mode must be bytes or verdict"},
		{
			"a rehearsal asked for a verdict",
			with("--mode", "verdict", "--rehearsal", "--subjects", f.subjects),
			"a rehearsal must never assemble a PASSED verdict",
		},
		{
			"a rehearsal asked for a report",
			with("--rehearsal", "--json", "--subjects", f.subjects),
			"--json has no report to carry in a rehearsal — nothing is judged",
		},
		{
			"an implausible release tag",
			with("--release-tag", "1.0.0; rm -rf", "--subjects", f.subjects),
			"--release-tag is not a plausible release tag",
		},
		{
			"a package that is not name@version",
			with("--package", ".tgz=widget", "--subjects", f.subjects),
			`invalid value ".tgz=widget" for flag -package: --package must be <extension>=<name>@<version>, got ".tgz=widget"`,
		},
		{
			"a package with no extension",
			with("--package", "@acme/widget@1.0.0", "--subjects", f.subjects),
			`invalid value "@acme/widget@1.0.0" for flag -package: ` +
				`--package must be <extension>=<name>@<version>, got "@acme/widget@1.0.0"`,
		},
		{
			"a package declared twice for one extension",
			with("--package", ".tgz=a@1.0.0", "--package", ".tgz=b@1.0.0", "--subjects", f.subjects),
			`invalid value ".tgz=b@1.0.0" for flag -package: --package names .tgz twice — one extension, one package`,
		},
		{
			"an unreadable policy",
			[]string{"--policy", f.path("absent.json"), "--repo", "a/b"},
			"reading the policy (--policy): open " + f.path("absent.json") + ": no such file or directory",
		},
		{
			"a policy the loader refuses",
			[]string{"--policy", f.subjects, "--repo", "a/b", "--subjects", f.subjects},
			f.subjects + ": policy: jsonx: decode: jsontext: invalid character 'a' at start of value",
		},
		{
			"a policy with no published section",
			[]string{"--policy", f.bare, "--repo", "a/b", "--subjects", f.subjects},
			"the policy declares no published section — which registry serves which file is the policy's to say",
		},
		{
			"an unreadable subjects manifest", with("--subjects", f.path("absent.sha256")),
			"reading the subjects (--subjects): open " + f.path("absent.sha256") + ": no such file or directory",
		},
		{"a malformed record", with("--subjects", f.path("junk.sha256")), "subject line 1 is not a sha256sum record"},
		{
			"an unreadable images file", with("--images", f.path("absent.json")),
			"reading the images (--images): open " + f.path("absent.json") + ": no such file or directory",
		},
		{
			"images that are no array",
			with("--images", f.path("bad-images.json")),
			"images is not a JSON array of {image, tag, digest}",
		},
		{
			"nothing to prove",
			with("--subjects", f.path("empty.sha256")),
			"nothing to verify — an empty proof is not a proof",
		},
		{
			"a file no registry claims and no release declared",
			with("--subjects", f.path("asset.sha256")),
			"widget-linux.tar.gz: no registry claims this subject type and no release-tag was declared",
		},
		{
			"a declared-coordinate file with no package",
			with("--subjects", f.subjects),
			"acme-widget-1.0.0.tgz is a .tgz subject but no package was declared for .tgz",
		},
		{
			"a debt file that parses as nothing",
			with("--subjects", f.subjects, "--package", ".tgz=@acme/widget@1.0.0", "--debt", f.path("debt.txt")),
			"report: " + f.path("debt.txt") + `:1: "this is not a debt line" is not subject(assertion)`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stores.asked = nil

			refusedAsUsage(t, e, append([]string{"assert", "published"}, tt.args...),
				"stele assert published: "+tt.want+"\n")

			if len(stores.asked) != 0 {
				t.Fatalf("a refused input still asked the stores: %q", stores.asked)
			}
		})
	}
}

func TestAssertPublishedVerdicts(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	f := newPubFixture(t)
	e.pulls(clitest.ScriptedOCI{Resolved: "sha256:" + pubA})

	pkg := []string{"--package", ".tgz=@acme/widget@1.0.0"}

	tests := []struct {
		name    string
		stores  *pubStores
		args    []string
		code    int
		stdout  []string
		stderr  string
		written string // "" when --out must not be written
	}{
		{
			name:   "every subject proved: PASS, the manifest written as the report judged it",
			stores: liveStores(),
			args:   append([]string{"--subjects", f.subjects, "--images", f.images}, pkg...),
			code:   command.ExitOK,
			stdout: []string{"assert: published: verified widget-1.0.0.crate", "assert: PASS"},
			written: pubA + "  widget-1.0.0.crate\n" + pubB + "  acme-widget-1.0.0.tgz\n" +
				pubA + "  ghcr.io/acme/widget\n",
		},
		{
			name:   "images alone are something to prove",
			stores: &pubStores{}, args: []string{"--images", f.images},
			code: command.ExitOK, stdout: []string{"assert: PASS"},
			written: pubA + "  ghcr.io/acme/widget\n",
		},
		{
			name: "a release asset is fetched from the forge's public address",
			stores: &pubStores{served: map[string]string{
				"https://github.com/acme/widget/releases/download/v1.0.0/widget-linux.tar.gz": pubA,
			}},
			args:    []string{"--subjects", f.path("asset.sha256"), "--release-tag", "v1.0.0"},
			code:    command.ExitOK,
			stdout:  []string{"assert: PASS"},
			written: pubA + "  widget-linux.tar.gz\n",
		},
		{
			name: "a store serving other bytes: FAIL, named, nothing written",
			stores: &pubStores{served: map[string]string{
				"https://crates.example/crates/widget/widget-1.0.0.crate": pubB,
				"https://npm.example/@acme/widget/-/widget-1.0.0.tgz":     pubB,
			}},
			args: append([]string{"--subjects", f.subjects}, pkg...),
			code: command.ExitRefused,
			stdout: []string{
				"assert: widget-1.0.0.crate: published-bytes: the store served other bytes than were built" +
					` (expected "` + pubA + `", actual "` + pubB + `")`,
				"assert: FAIL",
			},
		},
		{
			name:   "a store that would not answer: CANNOT_JUDGE, named, nothing written",
			stores: &pubStores{},
			args:   append([]string{"--subjects", f.subjects}, pkg...),
			code:   command.ExitBlind,
			stdout: []string{
				"assert: widget-1.0.0.crate: published-read: widget-1.0.0.crate: not served after 10 minutes",
				"assert: CANNOT_JUDGE",
			},
			stderr: "stele assert: the run could not see enough to judge",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.stores.serve(e)

			out := filepath.Join(t.TempDir(), "verified.sha256")
			args := append([]string{"--policy", f.policy, "--repo", "acme/widget", "--out", out}, tt.args...)

			got := runPublished(t, e, args...)
			if got.Code != tt.code {
				t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", got.Code, tt.code, got.Stdout, got.Stderr)
			}

			for _, want := range tt.stdout {
				if !strings.Contains(got.Stdout, want) {
					t.Errorf("stdout lacks %q:\n%s", want, got.Stdout)
				}
			}

			if !strings.Contains(got.Stderr, tt.stderr) {
				t.Errorf("stderr = %q, want it to contain %q", got.Stderr, tt.stderr)
			}

			written, err := os.ReadFile(out)
			switch {
			case tt.written == "" && err == nil:
				t.Fatalf("a %d exit wrote the manifest:\n%s", got.Code, written)
			case tt.written != "" && string(written) != tt.written:
				t.Fatalf("manifest =\n%s\nwant\n%s", written, tt.written)
			}
		})
	}
}

func TestAssertPublishedJSON(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	f := newPubFixture(t)
	liveStores().serve(e)

	got := runPublished(t, e, "--policy", f.policy, "--repo", "acme/widget", "--json",
		"--subjects", f.subjects, "--package", ".tgz=@acme/widget@1.0.0")
	if got.Code != command.ExitOK {
		t.Fatalf("exit %d\nstderr: %s", got.Code, got.Stderr)
	}

	for _, want := range []string{`"target":"assert published"`, `"subject":"acme/widget"`, `"verdict":"PASS"`} {
		if !strings.Contains(got.Stdout, want) {
			t.Errorf("the report lacks %s:\n%s", want, got.Stdout)
		}
	}

	if !strings.Contains(got.Stderr, "assert: published: verified widget-1.0.0.crate") {
		t.Errorf("progress did not move to stderr: %q", got.Stderr)
	}
}

func TestAssertPublishedRehearsal(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	f := newPubFixture(t)
	stores := &pubStores{}
	stores.serve(e)

	out := filepath.Join(t.TempDir(), "verified.sha256")

	// No --package and no release: a rehearsal locates nothing and asks
	// nothing — it passes the manifest through, as the dry run always has.
	got := runPublished(t, e, "--policy", f.policy, "--repo", "acme/widget", "--rehearsal",
		"--subjects", f.subjects, "--images", f.images, "--out", out)
	if got.Code != command.ExitOK {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", got.Code, got.Stdout, got.Stderr)
	}

	for _, want := range []string{
		"assert: published: rehearsal: widget-1.0.0.crate was NOT proved against a registry",
		"assert: published: rehearsal: ghcr.io/acme/widget:1.0.0 was NOT resolved against the registry",
		"assert: published: rehearsal — 3 subject(s) passed through, none proved",
	} {
		if !strings.Contains(got.Stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, got.Stdout)
		}
	}

	if len(stores.asked) != 0 {
		t.Fatalf("a rehearsal asked the stores: %q", stores.asked)
	}

	written, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}

	want := pubA + "  widget-1.0.0.crate\n" + pubB + "  acme-widget-1.0.0.tgz\n" + pubA + "  ghcr.io/acme/widget\n"
	if string(written) != want {
		t.Fatalf("manifest =\n%s\nwant\n%s", written, want)
	}
}

// TestAssertPublishedBrokenOutputs holds the output guards: a manifest
// that could not be written, or a stream that broke, is never success.
func TestAssertPublishedBrokenOutputs(t *testing.T) {
	e := newAssertEnv(clitest.NewEnv(t))
	f := newPubFixture(t)
	liveStores().serve(e)

	unwritable := filepath.Join(f.dir, "no-such-dir", "verified.sha256")
	args := []string{
		"--policy", f.policy, "--repo", "acme/widget", "--subjects", f.subjects,
		"--package", ".tgz=@acme/widget@1.0.0",
	}

	if code := runPublished(t, e, append(args, "--out", unwritable)...).Code; code != command.ExitIO {
		t.Fatalf("an unwritable manifest exited %d, want %d", code, command.ExitIO)
	}

	if code := runPublished(t, e, append(args, "--rehearsal", "--out", unwritable)...).Code; code != command.ExitIO {
		t.Fatalf("an unwritable rehearsal manifest exited %d, want %d", code, command.ExitIO)
	}

	proof := append([]string{"assert", "published"}, args...)
	if code := e.run(t.Context(), proof, clitest.FailWriter{}, &bytes.Buffer{}); code != command.ExitIO {
		t.Fatalf("a broken progress stream exited %d, want %d", code, command.ExitIO)
	}

	rehearsal := append([]string{"assert", "published", "--rehearsal"}, args...)
	if code := e.run(t.Context(), rehearsal, clitest.FailWriter{}, &bytes.Buffer{}); code != command.ExitIO {
		t.Fatalf("a broken rehearsal stream exited %d, want %d", code, command.ExitIO)
	}

	failUsage := []string{"assert", "published", "--repo", "acme/widget"}
	if code := e.run(t.Context(), failUsage, &bytes.Buffer{}, clitest.FailWriter{}); code != command.ExitIO {
		t.Fatalf("a usage refusal on a broken stderr exited %d, want %d", code, command.ExitIO)
	}
}

// TestPublishedFetcherIsTheLadder: the shipped store read is the
// waiting rule's own fetcher, naming the tool to the host.
func TestPublishedFetcherIsTheLadder(t *testing.T) {
	t.Parallel()

	e := newAssertEnv(clitest.NewEnv(t))

	f, ok := e.newPublishedFetcher().(*published.Fetcher)
	if !ok {
		t.Fatalf("newPublishedFetcher = %T, want the published ladder", e.newPublishedFetcher())
	}

	if f.UserAgent != "stele assert published" {
		t.Fatalf("UserAgent = %q", f.UserAgent)
	}
}

// TestWriteJudgedLines: the judged set is written as the report carries
// it, and a set or a stream that is not one refuses.
func TestWriteJudgedLines(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	if err := writeJudgedLines(&out, jsonx.Raw(`["a  b", "c  d"]`)); err != nil || out.String() != "a  b\nc  d\n" {
		t.Errorf("writeJudgedLines wrote %q, %v", out.String(), err)
	}

	out.Reset()

	if err := writeJudgedLines(&out, jsonx.Raw(`{}`)); err == nil || out.Len() != 0 {
		t.Errorf("a set that is no list wrote %q, %v, want a refusal and nothing", out.String(), err)
	}

	err := writeJudgedLines(clitest.FailWriter{}, jsonx.Raw(`[]`))
	if err == nil || err.Error() != "writing the manifest: sink closed" {
		t.Errorf("writeJudgedLines to a dead stream = %v", err)
	}
}

// TestPackageFlag: an extension, a name and a version, each there. The
// version is after the last @, so a scoped name keeps its own.
func TestPackageFlag(t *testing.T) {
	t.Parallel()

	got := packageFlags{}
	for _, v := range []string{".tgz=@acme/widget@1.0.0", ".crate=w@2"} {
		if err := got.add(v); err != nil {
			t.Errorf("add(%q) = %v", v, err)
		}
	}

	want := packageFlags{".tgz": {Name: "@acme/widget", Version: "1.0.0"}, ".crate": {Name: "w", Version: "2"}}
	if !maps.Equal(got, want) {
		t.Errorf("packages = %v, want %v", got, want)
	}

	for _, v := range []string{"=w@1", ".tgz=w", ".tgz=@1", ".tgz=w@", ".tgz", ".tgz@1"} {
		if err := got.add(v); err == nil {
			t.Errorf("add(%q) was accepted", v)
		}
	}
}
