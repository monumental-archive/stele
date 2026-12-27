// A release's raw inputs (stele#400): a class's lines split into legs,
// the asset directory hashed in place, the bundles placed under the names
// the policy declares, and the machinery read from its tree.

package releaseinputs_test

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/assert"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/releaseinputs"
	"github.com/monumental-archive/stele/internal/policyfile"
	"github.com/monumental-archive/stele/internal/verify"
)

// The names a release ships in these rows.
const (
	widget      = "widget-linux-amd64.tar.gz"
	goBundle    = "attestations-go-binaries.intoto.jsonl"
	imageBundle = "attestations-image.intoto.jsonl"
	umbrella    = "attestations.intoto.jsonl"
)

// sumOf is what `sha256sum` prints for body.
func sumOf(body string) string {
	h := sha256.Sum256([]byte(body))

	return hex.EncodeToString(h[:])
}

// legLine is one subject line as a build leg emits it.
func legLine(target, name string) string { return target + " " + sumOf(name) + "  " + name + "\n" }

// built is the subject legLine names.
func built(name string) verify.Subject { return verify.Subject{Name: name, SHA256: sumOf(name)} }

// refusal is what err says, and "" for none.
func refusal(err error) string {
	if err == nil {
		return ""
	}

	return err.Error()
}

// lock takes every permission from path for the test's life, but for the
// ones in left.
func lock(t *testing.T, path string, left fs.FileMode) {
	t.Helper()

	if err := os.Chmod(path, left); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := os.Chmod(path, 0o700); err != nil {
			t.Error(err)
		}
	})
}

// evidence is a policy's evidence section, naming two classes' bundles
// and the umbrella one.
func evidence(t *testing.T) *assert.EvidencePolicy {
	t.Helper()

	doc, err := policyfile.Load([]byte("{" + clitest.MinimalMembers + `, "evidence": {
	  "sbomSuffix": ".spdx.json", "checksums": "checksums.txt",
	  "umbrellaBundle": "` + umbrella + `", "manifestAsset": "evidence-manifest.json",
	  "classes": {
	    "go-binary": {"bundles": ["` + goBundle + `"]}, "oci-image": {"bundles": ["` + imageBundle + `"]}
	  }}}`))
	if err != nil {
		t.Fatal(err)
	}

	pol, err := doc.Assert().EvidenceSection()
	if err != nil {
		t.Fatal(err)
	}

	return pol
}

// TestClassLinesFlag: a value is cut at its first `=`, so a class can
// never carry one and a path may.
func TestClassLinesFlag(t *testing.T) {
	t.Parallel()

	var lines releaseinputs.ClassLines

	for _, value := range []string{"go-binary=a", " oci-image = b=c ", "=d"} {
		if err := lines.Set(value); err != nil {
			t.Fatalf("Set(%q) = %v", value, err)
		}
	}

	if got, want := lines.String(), "go-binary,oci-image,"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}

	for _, value := range []string{"go-binary", "go-binary=", "go-binary= "} {
		if got, want := refusal(lines.Set(value)), `"`+value+`" is not <class>=<file>`; got != want {
			t.Errorf("Set(%q) = %q, want %q", value, got, want)
		}
	}
}

// classLines is the flag given once for each class and text of pairs.
func classLines(t *testing.T, pairs ...string) releaseinputs.ClassLines {
	t.Helper()

	var lines releaseinputs.ClassLines

	for pair := range slices.Chunk(pairs, 2) {
		dir := t.TempDir()
		clitest.WriteTree(t, dir, map[string]string{"a=b/lines": pair[1]})

		if err := lines.Set(pair[0] + "=" + filepath.Join(dir, "a=b", "lines")); err != nil {
			t.Fatal(err)
		}
	}

	return lines
}

func TestSplitClassLines(t *testing.T) {
	t.Parallel()

	leg := func(class, target string, names ...string) releaseinputs.LegSubjects {
		l := releaseinputs.LegSubjects{Class: class, Target: target, Flag: releaseinputs.FlagLegLines}
		for _, name := range names {
			l.Subjects = append(l.Subjects, built(name))
		}

		return l
	}

	for _, tt := range []struct {
		name  string
		lines []string
		want  []releaseinputs.LegSubjects
	}{
		{name: "no lines"},
		{"one leg", []string{"go-binary", legLine("linux-amd64", widget)}, []releaseinputs.LegSubjects{
			leg("go-binary", "linux-amd64", widget),
		}},
		{
			"a target's lines are one leg, in the order the targets appear",
			[]string{
				"go-binary", legLine("linux", "a") + legLine("darwin", "b") + legLine("linux", "c"),
				"oci-image", legLine("linux", "d"),
			},
			[]releaseinputs.LegSubjects{
				leg("go-binary", "linux", "a", "c"), leg("go-binary", "darwin", "b"), leg("oci-image", "linux", "d"),
			},
		},
		{
			"blank lines are not lines",
			[]string{"go-binary", "\n  \n" + strings.TrimSuffix(legLine("linux", "a"), "\n") + "\r\r\n\n"},
			[]releaseinputs.LegSubjects{leg("go-binary", "linux", "a")},
		},
		{
			// The orchestrator passes a derived class name that is empty
			// exactly when that class built nothing: no refusal.
			"a class with no lines contributes nothing, however often it is named",
			[]string{"", "", "", "\n \n", "go-binary", "", "go-binary", legLine("linux", "a")},
			[]releaseinputs.LegSubjects{leg("go-binary", "linux", "a")},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := releaseinputs.SplitClassLines(releaseinputs.FlagLegLines, classLines(t, tt.lines...))
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("SplitClassLines = %+v, %v, want %+v", got, err, tt.want)
			}
		})
	}
}

// TestSplitClassLinesRefusals: every refusal of the split names the flag,
// the class and the line. The untargeted row is the .github#637 fix:
// without the refusal the line's digest would become its target, and the
// artifact would go unclaimed.
func TestSplitClassLinesRefusals(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name  string
		lines []string
		want  string
	}{
		{
			"lines with no class",
			[]string{"", legLine("linux", "a")},
			"--registry-lines: subjects arrived with no class to attribute them to",
		},
		{
			"an untargeted line",
			[]string{"go-binary", sumOf("a") + "\n"},
			"--registry-lines go-binary line 1: subject line names no target — an untargeted artifact no scoped" +
				" rebuild judges",
		},
		{
			"a line that opens with its separator",
			[]string{"go-binary", " " + sumOf("a") + "  a\n"},
			"--registry-lines go-binary line 1: subject line names no target — an untargeted artifact no scoped" +
				" rebuild judges",
		},
		{
			"a target with a path character",
			[]string{"go-binary", "\n" + legLine("../linux", "a")},
			`--registry-lines go-binary line 2: target "../linux" is not a plain name — a target names a build` +
				" leg, and a path character in one names a place",
		},
		{
			"a record that is not sha256sum's",
			[]string{"go-binary", legLine("linux", "a") + "linux nonsense\n"},
			"--registry-lines go-binary line 2: manifest: subject line 1 is not a sha256sum record",
		},
		{
			"one class's lines twice",
			[]string{"go-binary", legLine("linux", "a"), "go-binary", legLine("darwin", "b")},
			"--registry-lines names go-binary twice — one class's legs arrive as one set of lines",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := releaseinputs.SplitClassLines(releaseinputs.FlagRegistryLines, classLines(t, tt.lines...))
			if got != nil || !strings.HasPrefix(refusal(err), tt.want) {
				t.Errorf("SplitClassLines = %+v, %v, want %q", got, err, tt.want)
			}
		})
	}

	t.Run("lines that cannot be read", func(t *testing.T) {
		t.Parallel()

		var lines releaseinputs.ClassLines
		if err := lines.Set("go-binary=/no/such/lines"); err != nil {
			t.Fatal(err)
		}

		want := "reading the go-binary lines (--leg-lines): open /no/such/lines: no such file or directory"
		if _, err := releaseinputs.SplitClassLines(releaseinputs.FlagLegLines, lines); refusal(err) != want {
			t.Errorf("SplitClassLines = %v, want %q", err, want)
		}
	})
}

func TestLegSubjectsKey(t *testing.T) {
	t.Parallel()

	leg := releaseinputs.LegSubjects{Class: "go-binary", Target: "linux-amd64"}
	if got := leg.Key(); got != "go-binary:linux-amd64" {
		t.Errorf("Key() = %q", got)
	}
}

func TestAssetsDirectory(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clitest.WriteTree(t, dir, map[string]string{"file": ""})

	file, absent := filepath.Join(dir, "file"), filepath.Join(dir, "absent")

	for path, want := range map[string]string{
		dir:    "",
		file:   "--assets-dir: " + file + " is not a directory",
		absent: "--assets-dir: stat " + absent + ": no such file or directory",
	} {
		if err := releaseinputs.AssetsDirectory(path); refusal(err) != want {
			t.Errorf("AssetsDirectory(%s) = %v, want %q", path, err, want)
		}
	}
}

// TestHashAssetsDir: `sha256sum ./*` over the directory, in byte order.
func TestHashAssetsDir(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clitest.WriteTree(t, dir, map[string]string{"b": "b", "a": "a", "C": "C"})

	got, err := releaseinputs.HashAssetsDir(dir)
	if want := []verify.Subject{built("C"), built("a"), built("b")}; err != nil || !slices.Equal(got, want) {
		t.Errorf("HashAssetsDir = %+v, %v, want %+v", got, err, want)
	}
}

func TestHashAssetsDirRefusals(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name  string
		spoil func(t *testing.T, dir string)
		want  string
	}{
		{"a dotfile", func(t *testing.T, dir string) {
			t.Helper()
			clitest.WriteTree(t, dir, map[string]string{".github.spdx.json": ""})
		}, "--assets-dir: .github.spdx.json is a dotfile — it would ship unpinned, as the shell's glob skipped it"},
		{"a subdirectory", func(t *testing.T, dir string) {
			t.Helper()
			clitest.WriteTree(t, dir, map[string]string{"nested/a": ""})
		}, "--assets-dir: nested is not a regular file — a release's assets are files"},
		{"a name holding a backslash", func(t *testing.T, dir string) {
			t.Helper()
			// A name character here, not a separator.
			clitest.WriteTree(t, dir, map[string]string{`odd\name`: ""})
		}, `--assets-dir: "odd\\name" carries a character a sha256sum record cannot`},
		{"a name holding a line end", func(t *testing.T, dir string) {
			t.Helper()
			clitest.WriteTree(t, dir, map[string]string{"odd\nname": ""})
		}, `--assets-dir: "odd\nname" carries a character a sha256sum record cannot`},
		{"a dangling link", func(t *testing.T, dir string) {
			t.Helper()

			if err := os.Symlink("nowhere", filepath.Join(dir, "gone")); err != nil {
				t.Fatal(err)
			}
		}, "--assets-dir: statat gone: no such file or directory"},
		{"a file linked out of the directory", func(t *testing.T, dir string) {
			t.Helper()
			clitest.LinkOut(t, filepath.Join(dir, widget))
		}, "--assets-dir: statat " + widget + ": " + clitest.Escaped},
		{"an asset that cannot be read", func(t *testing.T, dir string) {
			t.Helper()
			lock(t, filepath.Join(dir, widget), 0)
		}, "--assets-dir: release: hashing " + widget + ": openat " + widget + ": permission denied"},
		{"a directory that cannot be opened", func(t *testing.T, dir string) {
			t.Helper()
			lock(t, dir, 0)
		}, "--assets-dir: open DIR: permission denied"},
		{"a directory that cannot be entered", func(t *testing.T, dir string) {
			t.Helper()
			lock(t, dir, 0o400)
		}, "--assets-dir: openat .: permission denied"},
		{"nothing shipped", func(t *testing.T, dir string) {
			t.Helper()

			if err := os.Remove(filepath.Join(dir, widget)); err != nil {
				t.Fatal(err)
			}
		}, "--assets-dir: the directory is empty — a manifest that lists nothing says nothing about what the" +
			" release published"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			clitest.WriteTree(t, dir, map[string]string{widget: widget})
			tt.spoil(t, dir)

			got, err := releaseinputs.HashAssetsDir(dir)
			if want := strings.ReplaceAll(tt.want, "DIR", dir); got != nil || refusal(err) != want {
				t.Errorf("HashAssetsDir = %+v, %v, want %q", got, err, want)
			}
		})
	}
}

// names lists what a directory holds.
func names(t *testing.T, dir string) []string {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}

	return out
}

// TestPlaceBundles (stele#400, the orchestrator's ruling C): each
// directory holds one bundle and is the name it is placed as; a single
// flat file, which is how download-artifact delivers exactly one
// artifact, is the policy's umbrella bundle.
func TestPlaceBundles(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name      string
		bundles   map[string]string
		rehearsal bool
		placed    map[string]string
		note      string
	}{
		{
			name:    "a directory for each class",
			bundles: map[string]string{goBundle + "/bundle.jsonl": "go", imageBundle + "/other.jsonl": "image"},
			placed:  map[string]string{goBundle: "go", imageBundle: "image"},
			note:    "2 attestation bundle(s) placed",
		},
		{
			name:    "one flat file",
			bundles: map[string]string{"bundle.jsonl": "all"},
			placed:  map[string]string{umbrella: "all"},
			note:    "1 attestation bundle(s) placed",
		},
		{
			name:      "a rehearsal with a bundle",
			bundles:   map[string]string{"bundle.jsonl": "all"},
			rehearsal: true,
			placed:    map[string]string{umbrella: "all"},
			note:      "1 attestation bundle(s) placed",
		},
		{name: "a rehearsal with none", rehearsal: true, note: "rehearsal: no Sigstore bundle to attach"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			bundles, assets := t.TempDir(), t.TempDir()
			clitest.WriteTree(t, bundles, tt.bundles)

			notes, err := releaseinputs.PlaceBundles(bundles, assets, evidence(t), tt.rehearsal)
			if err != nil || !slices.Equal(notes, []string{tt.note}) {
				t.Fatalf("PlaceBundles = %q, %v, want %q", notes, err, tt.note)
			}

			if got := names(t, assets); len(got) != len(tt.placed) {
				t.Errorf("placed %q, want %d", got, len(tt.placed))
			}

			for name, body := range tt.placed {
				if got := clitest.MustRead(t, filepath.Join(assets, name)); got != body {
					t.Errorf("%s holds %q, want %q", name, got, body)
				}
			}

			// Placed, not copied.
			for name := range tt.bundles {
				if _, err := os.Stat(filepath.Join(bundles, name)); !os.IsNotExist(err) {
					t.Errorf("%s is still among the bundles: %v", name, err)
				}
			}
		})
	}
}

// TestPlaceBundlesRefusals: every layout is checked before any bundle
// moves, so a refusal leaves both directories as they were. The two-files
// row is the other half of .github#682: the shell's `find -print -quit`
// stopped at whichever file it met first, so a directory holding two
// bundles shipped one of them silently.
func TestPlaceBundlesRefusals(t *testing.T) {
	t.Parallel()

	const none = "--bundles-dir: no Sigstore bundle — a release without evidence does not publish"

	for _, tt := range []struct {
		name    string
		bundles map[string]string
		spoil   func(t *testing.T, bundles, assets string)
		want    string
	}{
		{name: "no bundle", want: none},
		{
			name: "no bundle directory", want: none,
			spoil: func(t *testing.T, bundles, _ string) {
				t.Helper()

				if err := os.Remove(bundles); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "a bundle directory that cannot be read", want: "--bundles-dir: open BUNDLES: permission denied",
			spoil: func(t *testing.T, bundles, _ string) { t.Helper(); lock(t, bundles, 0) },
		},
		{
			name: "a directory with two files", bundles: map[string]string{goBundle + "/a": "", goBundle + "/b": ""},
			want: "--bundles-dir: " + goBundle + " holds 2 files (a, b) — one bundle is one file, and choosing one" +
				" would ship whichever was listed first",
		},
		{
			name: "a directory with none", want: "--bundles-dir: empty bundle for " + goBundle,
			spoil: func(t *testing.T, bundles, _ string) {
				t.Helper()

				if err := os.Mkdir(filepath.Join(bundles, goBundle), 0o700); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "a directory in a bundle's own", bundles: map[string]string{goBundle + "/nested/a": ""},
			want: "--bundles-dir: " + goBundle + " holds nested, which is not a file — a bundle is one file",
		},
		{
			name: "a bundle's directory that cannot be read", bundles: map[string]string{goBundle + "/a": ""},
			spoil: func(t *testing.T, bundles, _ string) { t.Helper(); lock(t, filepath.Join(bundles, goBundle), 0) },
			want:  "--bundles-dir: open BUNDLES/" + goBundle + ": permission denied",
		},
		{
			name: "a name the policy does not declare", bundles: map[string]string{goBundle + "/a": "", "go-bundle/a": ""},
			want: "--bundles-dir: go-bundle is not a name the policy's evidence vocabulary declares — a provenance" +
				" placed under it would be typed and judged as a build subject",
		},
		{
			name: "a flat file beside a directory", bundles: map[string]string{goBundle + "/a": "", "flat": ""},
			want: "--bundles-dir holds both a flat bundle (flat) and bundle directories (" + goBundle + ") — one" +
				" layout, or one release's provenance has two names",
		},
		{
			name:    "flat files beside directories",
			bundles: map[string]string{goBundle + "/a": "", imageBundle + "/a": "", "flat": "", "level": ""},
			want: "--bundles-dir holds both a flat bundle (flat, level) and bundle directories (" + goBundle + ", " +
				imageBundle + ") — one" +
				" layout, or one release's provenance has two names",
		},
		{
			name: "two flat files", bundles: map[string]string{"a": "", "b": ""},
			want: "--bundles-dir holds 2 flat files (a, b) — a flat bundle is the release's one umbrella bundle, and" +
				" choosing one would ship whichever was listed first",
		},
		{
			name: "a dotfile", bundles: map[string]string{".hidden": ""},
			want: "--bundles-dir: .hidden is a dotfile — a bundle is placed by its name, and a hidden name ships hidden",
		},
		{
			name: "a name that already ships", bundles: map[string]string{goBundle + "/a": "", imageBundle + "/a": ""},
			spoil: func(t *testing.T, _, assets string) {
				t.Helper()
				clitest.WriteTree(t, assets, map[string]string{imageBundle: "stale"})
			},
			want: "--bundles-dir: " + imageBundle + " already ships in --assets-dir — one name, one file",
		},
		{
			name: "an asset directory that cannot be entered", bundles: map[string]string{goBundle + "/a": ""},
			spoil: func(t *testing.T, _, assets string) { t.Helper(); lock(t, assets, 0) },
			want:  "--assets-dir: lstat ASSETS/" + goBundle + ": permission denied",
		},
		{
			name: "an asset directory that cannot be written", bundles: map[string]string{goBundle + "/a": ""},
			spoil: func(t *testing.T, _, assets string) { t.Helper(); lock(t, assets, 0o500) },
			want: "--bundles-dir: placing " + goBundle + ": rename BUNDLES/" + goBundle + "/a ASSETS/" + goBundle +
				": permission denied",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			bundles, assets := t.TempDir(), t.TempDir()
			clitest.WriteTree(t, bundles, tt.bundles)

			if tt.spoil != nil {
				tt.spoil(t, bundles, assets)
			}

			notes, err := releaseinputs.PlaceBundles(bundles, assets, evidence(t), false)
			if want := strings.NewReplacer("BUNDLES", bundles, "ASSETS", assets).Replace(tt.want); notes != nil ||
				refusal(err) != want {
				t.Errorf("PlaceBundles = %q, %v, want %q", notes, err, want)
			}

			for name := range tt.bundles {
				if _, err := os.Lstat(filepath.Join(bundles, name)); os.IsNotExist(err) {
					t.Errorf("a refused layout moved %s", name)
				}
			}
		})
	}
}

// TestMachineryOfTree: a tree that states no version refuses the way the
// shell's awk read did.
func TestMachineryOfTree(t *testing.T) {
	t.Parallel()

	const citation = "cff-version: 1.2.0\ndate-released: 2026-11-17\n"

	for _, tt := range []struct{ name, file, content, version, want string }{
		{name: "a version", file: "CITATION.cff", content: citation + "version: 1.40.0\n", version: "1.40.0"},
		{
			name: "no version mirror", file: "README.md",
			want: "manifest: no version mirrors in this tree — the manifest cannot state its machinery",
		},
		{
			name: "a mirror naming no version", file: "CITATION.cff", content: citation,
			want: "manifest: CITATION.cff carries no version",
		},
		{
			name: "a virtual workspace", file: "Cargo.toml", content: "[workspace]\n",
			want: "manifest: a virtual workspace has no root version",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			clitest.WriteTree(t, dir, map[string]string{tt.file: tt.content})

			want := tt.want
			if want != "" {
				want = "--machinery-tree " + dir + ": " + want
			}

			if got, err := releaseinputs.MachineryOfTree(dir); got != tt.version || refusal(err) != want {
				t.Errorf("MachineryOfTree = %q, %v, want %q, %q", got, err, tt.version, want)
			}
		})
	}
}
