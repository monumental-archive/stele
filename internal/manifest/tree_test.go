// The tree's boundary: what leaves the directory the operator named is
// refused by the read or the write that would follow it, and a rewrite
// only ever replaces a file the tree still holds.

package manifest_test

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/manifest"
)

const crate = "[package]\nname = \"demo\"\nversion = \"0.9.0\"\nlicense = \"MIT\"\n"

// read is one file's contents in the tree at dir.
func read(t *testing.T, dir, name string) string {
	t.Helper()

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close() //nolint:errcheck // read-only close

	b, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

// link makes the tree's file name a symlink to target.
func link(t *testing.T, target, dir, name string) {
	t.Helper()

	if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

func detectVersion(root string) (string, error) {
	set, err := manifest.Detect(root)
	if err != nil {
		return "", err
	}

	return set.Version()
}

// TestTreeRefusesWhatLeavesIt: every reader, on a path that leaves the
// tree; a symlink that stays inside is followed.
func TestTreeRefusesWhatLeavesIt(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name  string
		files map[string]string
		// arrange links or writes what leaves the tree; outside is a
		// second tree beside root holding the same file names.
		arrange func(t *testing.T, root, outside string)
		read    func(root string) (string, error)
		want    string
		refusal string
	}{
		{
			name: "Detect on a manifest symlinked out of the tree",
			arrange: func(t *testing.T, root, outside string) {
				t.Helper()
				link(t, filepath.Join(outside, "Cargo.toml"), root, "Cargo.toml")
			},
			read:    detectVersion,
			refusal: "manifest: reading Cargo.toml: openat Cargo.toml: path escapes from parent",
		},
		{
			name:  "Detect on a manifest symlinked inside the tree",
			files: map[string]string{"real/Cargo.toml": crate},
			arrange: func(t *testing.T, root, _ string) {
				t.Helper()
				link(t, filepath.Join("real", "Cargo.toml"), root, "Cargo.toml")
			},
			read: detectVersion,
			want: "0.9.0",
		},
		{
			name: "CargoPackageField on a manifest symlinked out of the tree",
			arrange: func(t *testing.T, root, outside string) {
				t.Helper()
				link(t, filepath.Join(outside, "Cargo.toml"), root, "Cargo.toml")
			},
			read: func(root string) (string, error) {
				value, _, err := manifest.CargoPackageField(root, "license")

				return value, err
			},
			refusal: "manifest: reading Cargo.toml: openat Cargo.toml: path escapes from parent",
		},
		{
			name: "ReuseLicence on a REUSE.toml symlinked out of the tree",
			arrange: func(t *testing.T, root, outside string) {
				t.Helper()
				link(t, filepath.Join(outside, "REUSE.toml"), root, "REUSE.toml")
			},
			read: func(root string) (string, error) {
				value, _, err := manifest.ReuseLicence(root)

				return value, err
			},
			refusal: "manifest: reading REUSE.toml: openat REUSE.toml: path escapes from parent",
		},
		{
			// The two trees are siblings, so the name is the way out.
			name:  "MemberVersion with a package.workspace outside the tree",
			files: map[string]string{"a/README": ""},
			arrange: func(t *testing.T, root, outside string) {
				t.Helper()

				manifestPath := filepath.Join(root, "a", "Cargo.toml")
				named := "[package]\nworkspace = \"../../" + filepath.Base(outside) + "\"\nversion.workspace = true\n"

				if err := os.WriteFile(manifestPath, []byte(named), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			read: func(root string) (string, error) {
				site, err := manifest.MemberVersion(root, "a")

				return site.Value, err
			},
			refusal: "path escapes from parent",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			root := tree(t, tt.files)
			outside := tree(t, map[string]string{
				"Cargo.toml": crate + "\n[workspace.package]\nversion = \"6.6.6\"\n",
				"REUSE.toml": reuseAggregate,
			})
			tt.arrange(t, root, outside)

			got, err := tt.read(root)
			if tt.refusal == "" {
				if err != nil || got != tt.want {
					t.Fatalf("read = %q, %v, want %q", got, err, tt.want)
				}

				return
			}

			if err == nil || !strings.Contains(err.Error(), tt.refusal) {
				t.Fatalf("read = %q, %v, want it to name %q", got, err, tt.refusal)
			}
		})
	}
}

// TestRewriteNeverCreatesAFile: a manifest that vanished since it was
// read is refused, and the refusal leaves nothing in its place.
func TestRewriteNeverCreatesAFile(t *testing.T) {
	t.Parallel()

	dir := tree(t, map[string]string{"Cargo.toml": crate})
	path := filepath.Join(dir, "Cargo.toml")

	set, err := manifest.Detect(dir)
	if err != nil {
		t.Fatalf("Detect = %v", err)
	}

	if rerr := os.Remove(path); rerr != nil {
		t.Fatal(rerr)
	}

	_, err = set.Rewrite("1.0.0", "2026-01-01")
	if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "manifest: writing Cargo.toml: ") {
		t.Errorf("Rewrite = %v, want the absent file named", err)
	}

	if _, serr := os.Lstat(path); !errors.Is(serr, os.ErrNotExist) {
		t.Errorf("Lstat = %v, want no file: the rewrite created one", serr)
	}
}

// TestRewriteThroughASymlink: a manifest replaced by a symlink since it
// was read is written through when it stays inside the tree and refused
// when it leaves, the file outside untouched.
func TestRewriteThroughASymlink(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		// target is the tree the symlink points into, given the tree
		// rewritten and one beside it.
		target  func(root, outside string) string
		link    func(target string) string
		version string
		refusal string
	}{
		{
			name:    "inside the tree",
			target:  func(root, _ string) string { return root },
			link:    func(string) string { return "real.toml" },
			version: "1.0.0",
		},
		{
			name:    "out of the tree",
			target:  func(_, outside string) string { return outside },
			link:    func(target string) string { return filepath.Join(target, "real.toml") },
			version: "0.9.0",
			refusal: "manifest: writing Cargo.toml: openat Cargo.toml: path escapes from parent",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			root := tree(t, map[string]string{"Cargo.toml": crate, "real.toml": crate})
			target := tt.target(root, tree(t, map[string]string{"real.toml": crate}))

			set, err := manifest.Detect(root)
			if err != nil {
				t.Fatalf("Detect = %v", err)
			}

			if rerr := os.Remove(filepath.Join(root, "Cargo.toml")); rerr != nil {
				t.Fatal(rerr)
			}

			link(t, tt.link(target), root, "Cargo.toml")

			_, err = set.Rewrite("1.0.0", "2026-01-01")
			if tt.refusal == "" && err != nil {
				t.Errorf("Rewrite = %v", err)
			}

			if tt.refusal != "" && (err == nil || !strings.Contains(err.Error(), tt.refusal)) {
				t.Errorf("Rewrite = %v, want it to name %q", err, tt.refusal)
			}

			want := strings.Replace(crate, "0.9.0", tt.version, 1)
			if got := read(t, target, "real.toml"); got != want {
				t.Errorf("real.toml = %q, want %q", got, want)
			}
		})
	}
}

// openRoot opens the tree at dir for the length of the test.
func openRoot(t *testing.T, dir string) *os.Root {
	t.Helper()

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})

	return root
}

// contents is what every mirror of the tree at dir holds, a file that
// cannot be read standing as its refusal.
func contents(t *testing.T, dir string) map[string]string {
	t.Helper()

	root := openRoot(t, dir)
	held := make(map[string]string)

	for _, name := range []string{"CITATION.cff", "Cargo.toml"} {
		b, err := root.ReadFile(name)
		if err != nil {
			held[name] = err.Error()

			continue
		}

		held[name] = string(b)
	}

	return held
}

// TestRefusedRewriteChangesNothing: Cargo.toml is the second file a
// rewrite reaches, so its refusal arrives after CITATION.cff was
// accepted; neither may have changed, in the tree or outside it.
func TestRefusedRewriteChangesNothing(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		// arrange changes the tree at root after it was read; outside is
		// a second tree beside it holding the same files.
		arrange func(t *testing.T, root *os.Root, outside string)
		refusal string
	}{
		{
			name: "the second file removed",
			arrange: func(t *testing.T, root *os.Root, _ string) {
				t.Helper()

				if err := root.Remove("Cargo.toml"); err != nil {
					t.Fatal(err)
				}
			},
			refusal: "manifest: writing Cargo.toml: openat Cargo.toml: no such file or directory",
		},
		{
			name: "the second file made read-only",
			arrange: func(t *testing.T, root *os.Root, _ string) {
				t.Helper()

				if err := root.Chmod("Cargo.toml", 0o400); err != nil {
					t.Fatal(err)
				}
			},
			refusal: "manifest: writing Cargo.toml: openat Cargo.toml: permission denied",
		},
		{
			name: "the second file a symlink out of the tree",
			arrange: func(t *testing.T, root *os.Root, outside string) {
				t.Helper()

				if err := root.Remove("Cargo.toml"); err != nil {
					t.Fatal(err)
				}

				link(t, filepath.Join(outside, "Cargo.toml"), root.Name(), "Cargo.toml")
			},
			refusal: "manifest: writing Cargo.toml: openat Cargo.toml: path escapes from parent",
		},
		{
			name: "the second file edited",
			arrange: func(t *testing.T, root *os.Root, _ string) {
				t.Helper()

				if err := root.WriteFile("Cargo.toml", []byte(crate+"# edited\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			refusal: "manifest: Cargo.toml changed since it was read",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			files := map[string]string{"Cargo.toml": crate, "CITATION.cff": citationCff}
			dir, outside := tree(t, files), tree(t, files)

			set, err := manifest.Detect(dir)
			if err != nil {
				t.Fatalf("Detect = %v", err)
			}

			tt.arrange(t, openRoot(t, dir), outside)

			before, beforeOutside := contents(t, dir), contents(t, outside)

			if _, err := set.Rewrite("9.9.9", "2026-12-22"); err == nil || err.Error() != tt.refusal {
				t.Errorf("Rewrite = %v, want %q", err, tt.refusal)
			}

			if after := contents(t, dir); !maps.Equal(after, before) {
				t.Errorf("the refused rewrite changed the tree:\n%q\nwant\n%q", after, before)
			}

			if after := contents(t, outside); !maps.Equal(after, beforeOutside) {
				t.Errorf("the refused rewrite changed the tree beside it:\n%q\nwant\n%q", after, beforeOutside)
			}
		})
	}
}

// TestRewriteToAShorterVersion: a file is written in place, so the
// bytes past the new end are cut and not left behind.
func TestRewriteToAShorterVersion(t *testing.T) {
	t.Parallel()

	dir := tree(t, map[string]string{"Cargo.toml": strings.Replace(crate, "0.9.0", "0.9.0-alpha.1", 1)})

	set, err := manifest.Detect(dir)
	if err != nil {
		t.Fatalf("Detect = %v", err)
	}

	if _, err := set.Rewrite("0.9.0", "2026-12-22"); err != nil {
		t.Fatalf("Rewrite = %v", err)
	}

	if got := read(t, dir, "Cargo.toml"); got != crate {
		t.Errorf("Cargo.toml = %q, want %q", got, crate)
	}
}
