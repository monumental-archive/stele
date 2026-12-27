package manifest_test

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Masterminds/semver/v3"

	"github.com/monumental-archive/stele/internal/manifest"
)

// The canonical workspace shape prepare-release.sh assumes, with the
// traps that make pattern-matching wrong: an external dependency that
// legitimately shares the released version string, a sub-table spelling
// of an internal dependency, and comments that must survive a rewrite
// byte for byte.
const workspaceToml = `# workspace manifest
[workspace]
members = ["crates/core", "crates/cli"]

[workspace.package]
version = "0.9.0" # the mirrored version
edition = "2024"

[workspace.dependencies]
demo-core = { path = "crates/core", version = "0.9.0" }
serde = { version = "0.9.0", features = ["derive"] }
local-tool = { path = "tools/local" }

[workspace.dependencies.demo-cli]
path = "crates/cli"
version = "0.9.0"
`

const citationCff = `cff-version: 1.2.0
title: demo
version: 0.9.0
date-released: 2026-01-01
`

// TestDetectKinds: each kind whose root can state a version, which
// DetectRoot answers as Detect does.
func TestDetectKinds(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
		kind  string
		sites int
	}{
		{
			name:  "cargo workspace with citation",
			files: map[string]string{"Cargo.toml": workspaceToml, "CITATION.cff": citationCff},
			kind:  "cargo-workspace",
			// workspace version, two internal constraints, citation version
			// — and NOT serde (external) or local-tool (no version).
			sites: 4,
		},
		{
			name:  "single crate",
			files: map[string]string{"Cargo.toml": "[package]\nname = \"demo\"\nversion = \"0.9.0\"\n"},
			kind:  "cargo-package",
			sites: 1,
		},
		{
			name:  "no manifest at all",
			files: map[string]string{},
			kind:  "none",
			sites: 0,
		},
		{
			name:  "citation only",
			files: map[string]string{"CITATION.cff": citationCff},
			kind:  "none",
			sites: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := tree(t, tc.files)

			set, err := manifest.Detect(dir)
			if err != nil {
				t.Fatalf("Detect: %v", err)
			}

			if set.Kind != tc.kind {
				t.Errorf("Kind = %q, want %q", set.Kind, tc.kind)
			}

			if root, rerr := manifest.DetectRoot(dir); rerr != nil || !reflect.DeepEqual(root, set) {
				t.Errorf("DetectRoot = %+v, %v, want what Detect answers: %+v", root, rerr, set)
			}

			if len(set.Sites) != tc.sites {
				t.Errorf("len(Sites) = %d, want %d: %+v", len(set.Sites), tc.sites, set.Sites)
			}
		})
	}
}

func TestDetectRefuses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
		match string
	}{
		{
			name:  "a Cargo.toml with no version anywhere",
			files: map[string]string{"Cargo.toml": "[package]\nname = \"demo\"\n"},
			match: "neither",
		},
		{
			name:  "a Cargo.toml that does not parse",
			files: map[string]string{"Cargo.toml": "[package\n"},
			match: "parsing",
		},
		{
			name:  "a citation with no version",
			files: map[string]string{"CITATION.cff": "title: demo\ndate-released: 2026-01-01\n"},
			match: "no version",
		},
		{
			name:  "a citation with no date-released",
			files: map[string]string{"CITATION.cff": "title: demo\nversion: 0.9.0\n"},
			match: "no date-released",
		},
		{
			name:  "a quoted citation version",
			files: map[string]string{"CITATION.cff": "version: \"0.9.0\"\ndate-released: 2026-01-01\n"},
			match: "plain scalar",
		},
		{
			name:  "a citation that is not a mapping",
			files: map[string]string{"CITATION.cff": "- just\n- a list\n"},
			match: "not a YAML mapping",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := manifest.Detect(tree(t, tc.files))
			if err == nil || !strings.Contains(err.Error(), tc.match) {
				t.Fatalf("Detect() error = %v, want a refusal mentioning %q", err, tc.match)
			}
		})
	}
}

// TestDetectVirtualWorkspace: a root that declares a workspace and
// states no version is its own kind, by each way TOML declares the
// table, and its manifest holds no site. Without the table it is a
// shape nobody knows, and a caller that needs the root's version is
// refused either way.
func TestDetectVirtualWorkspace(t *testing.T) {
	t.Parallel()

	const (
		virtual = "manifest: a virtual workspace has no root version"
		unknown = "manifest: Cargo.toml carries neither workspace.package.version nor package.version; " +
			"an unknown manifest shape is added at the kind, not guessed at"
	)

	for _, tt := range []struct {
		name  string
		files map[string]string
		// fields are the sites Detect returns.
		fields []string
		// refusal is Detect's own, and rootRefusal is DetectRoot's.
		refusal, rootRefusal string
	}{
		{
			name:        "a bare header",
			files:       map[string]string{"Cargo.toml": "[workspace]\n"},
			rootRefusal: virtual,
		},
		{
			name:        "dotted keys and no header",
			files:       map[string]string{"Cargo.toml": "workspace.members = [\"crates/*\"]\n"},
			rootRefusal: virtual,
		},
		{
			name: "constraints on members are each member's version",
			files: map[string]string{
				"Cargo.toml": "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\n" +
					"a = { path = \"crates/a\", version = \"0.3.0\" }\nb = { path = \"crates/b\", version = \"1.2.0\" }\n",
			},
			rootRefusal: virtual,
		},
		{
			name:        "a citation beside it keeps its own site",
			files:       map[string]string{"Cargo.toml": "[workspace]\n", "CITATION.cff": citationCff},
			fields:      []string{"version"},
			rootRefusal: virtual,
		},
		{
			name:    "neither version and no workspace",
			files:   map[string]string{"Cargo.toml": "[profile.release]\nlto = true\n"},
			refusal: unknown, rootRefusal: unknown,
		},
		{
			name:    "neither version and a table nobody knows",
			files:   map[string]string{"Cargo.toml": "[workspaces]\nmembers = [\"crates/*\"]\n"},
			refusal: unknown, rootRefusal: unknown,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			root := tree(t, tt.files)

			if set, err := manifest.DetectRoot(root); set != nil || err == nil || err.Error() != tt.rootRefusal {
				t.Errorf("DetectRoot = %+v, %v, want the refusal %q", set, err, tt.rootRefusal)
			}

			set, err := manifest.Detect(root)
			if tt.refusal != "" {
				if set != nil || err == nil || err.Error() != tt.refusal {
					t.Errorf("Detect = %+v, %v, want the refusal %q", set, err, tt.refusal)
				}

				return
			}

			if err != nil {
				t.Fatalf("Detect = %v", err)
			}

			var fields []string
			for _, site := range set.Sites {
				fields = append(fields, site.Field)
			}

			if set.Kind != "cargo-virtual-workspace" || !slices.Equal(fields, tt.fields) {
				t.Errorf("Detect = %s with sites %q, want cargo-virtual-workspace with %q", set.Kind, fields, tt.fields)
			}
		})
	}
}

func TestVersionAgreement(t *testing.T) {
	t.Run("agreeing mirrors report the version", func(t *testing.T) {
		set, err := manifest.Detect(tree(t, map[string]string{
			"Cargo.toml": workspaceToml, "CITATION.cff": citationCff,
		}))
		if err != nil {
			t.Fatalf("Detect: %v", err)
		}

		v, err := set.Version()
		if err != nil {
			t.Fatalf("Version: %v", err)
		}

		if v != "0.9.0" {
			t.Errorf("Version = %q, want 0.9.0", v)
		}
	})

	t.Run("a disagreeing mirror is refused by name", func(t *testing.T) {
		set, err := manifest.Detect(tree(t, map[string]string{
			"Cargo.toml":   workspaceToml,
			"CITATION.cff": "version: 0.8.7\ndate-released: 2026-01-01\n",
		}))
		if err != nil {
			t.Fatalf("Detect: %v", err)
		}

		version, err := set.Version()
		if err == nil || !strings.Contains(err.Error(), "CITATION.cff version = \"0.8.7\"") {
			t.Fatalf("Version() error = %v, want the disagreeing site named", err)
		}

		if version != "" {
			t.Errorf("Version() = %q beside its refusal, want none", version)
		}
	})

	t.Run("no mirrors is its own fact", func(t *testing.T) {
		set, err := manifest.Detect(tree(t, nil))
		if err != nil {
			t.Fatalf("Detect: %v", err)
		}

		version, err := set.Version()
		if err == nil || err.Error() != "manifest: no version mirrors in this tree" {
			t.Errorf("Version() error = %v, want the absence of mirrors said", err)
		}

		if version != "" {
			t.Errorf("Version() = %q for a tree with no mirrors, want none", version)
		}
	})
}

// TestAgree: whether the mirrors, if there are any, carry one value.
func TestAgree(t *testing.T) {
	t.Parallel()

	const evidence = "; a disagreeing mirror is evidence of a broken earlier release, not something to repair here"

	for _, tt := range []struct {
		name    string
		values  []string
		refusal string
	}{
		{name: "no mirrors"},
		{name: "a lone mirror", values: []string{"0.9.0"}},
		{name: "one value", values: []string{"0.9.0", "0.9.0"}},
		{
			name: "every mirror off the first is named", values: []string{"0.9.0", "0.8.0", "0.9.0", "0.10.0"},
			refusal: `manifest: mirrors disagree — f f0 = "0.9.0", but f f1 = "0.8.0", f f3 = "0.10.0"` + evidence,
		},
		{
			name: "whichever sorts first", values: []string{"0.8.0", "0.9.0"},
			refusal: `manifest: mirrors disagree — f f0 = "0.8.0", but f f1 = "0.9.0"` + evidence,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := ""
			if err := versioned(tt.values).Agree(); err != nil {
				got = err.Error()
			}

			if got != tt.refusal {
				t.Errorf("Agree = %q, want %q", got, tt.refusal)
			}
		})
	}
}

// TestPending: which mirrors a rewrite to 0.10.0 may start from, after
// a release and before the first.
func TestPending(t *testing.T) {
	t.Parallel()

	released := semver.MustParse("0.9.0")

	for _, tt := range []struct {
		name    string
		base    *semver.Version
		values  []string
		refusal string
	}{
		{name: "every site at the last release", base: released, values: []string{"0.9.0", "0.9.0"}},
		{name: "every site at the next", base: released, values: []string{"0.10.0", "0.10.0"}},
		{name: "an interrupted rewrite", base: released, values: []string{"0.10.0", "0.9.0"}},
		{
			name: "each site outside the two is named", base: released, values: []string{"0.8.0", "0.9.0", "0.8.1"},
			refusal: `manifest: mirrors carry f f0 = "0.8.0", f f2 = "0.8.1" but the last release is 0.9.0; ` +
				"a mirror that moved on its own is evidence, not something to overwrite",
		},
		{
			name: "sites that agree on a third version", base: released, values: []string{"0.8.0", "0.8.0"},
			refusal: `manifest: mirrors carry f f0 = "0.8.0", f f1 = "0.8.0" but the last release is 0.9.0; ` +
				"a mirror that moved on its own is evidence, not something to overwrite",
		},
		{name: "no release, one common version", values: []string{"0.0.1", "0.0.1"}},
		{name: "no release, every site at the next", values: []string{"0.10.0", "0.10.0"}},
		{name: "no release, an interrupted rewrite", values: []string{"0.10.0", "0.0.1", "0.0.1"}},
		{
			name: "no release, an empty version is a version like any other", values: []string{"", "0.0.1"},
			refusal: `manifest: mirrors disagree — f f0 = "", but f f1 = "0.0.1"; ` +
				"a disagreeing mirror is evidence of a broken earlier release, not something to repair here",
		},
		{
			name: "no release, two versions beside the next", values: []string{"0.10.0", "0.0.1", "0.0.2"},
			refusal: `manifest: mirrors disagree — f f1 = "0.0.1", but f f2 = "0.0.2"; ` +
				"a disagreeing mirror is evidence of a broken earlier release, not something to repair here",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			set := &manifest.Set{}
			for i, value := range tt.values {
				set.Sites = append(set.Sites, manifest.Site{Path: "f", Field: fmt.Sprintf("f%d", i), Value: value})
			}

			got := ""
			if err := set.Pending(tt.base, semver.MustParse("0.10.0")); err != nil {
				got = err.Error()
			}

			if got != tt.refusal {
				t.Errorf("Pending = %q, want %q", got, tt.refusal)
			}
		})
	}
}

// versioned is a set of one site per value, each a field of one file.
func versioned(values []string) *manifest.Set {
	set := &manifest.Set{}
	for i, value := range values {
		set.Sites = append(set.Sites, manifest.Site{Path: "f", Field: fmt.Sprintf("f%d", i), Value: value})
	}

	return set
}

// TestForbidding: the sites that forbid a rewrite to 0.10.0, by the
// index of each, after a release and before the first.
func TestForbidding(t *testing.T) {
	t.Parallel()

	released := semver.MustParse("0.9.0")

	for _, tt := range []struct {
		name   string
		base   *semver.Version
		values []string
		want   []int
	}{
		{name: "no sites", base: released},
		{name: "the last release and the next, in a mix", base: released, values: []string{"0.10.0", "0.9.0"}},
		{
			name: "only the sites that carry neither", base: released,
			values: []string{"0.8.0", "0.9.0", "0.10.0", "0.8.1"}, want: []int{0, 3},
		},
		{name: "agreeing on a third version", base: released, values: []string{"0.8.0", "0.8.0"}, want: []int{0, 1}},
		{name: "no release, no sites"},
		{name: "no release, every site at the next", values: []string{"0.10.0", "0.10.0"}},
		{name: "no release, one common version", values: []string{"0.0.1", "0.0.1"}},
		{name: "no release, one common version and the next", values: []string{"0.0.1", "0.10.0", "0.0.1"}},
		{
			name:   "no release, every site not yet at the next when they disagree",
			values: []string{"0.0.1", "0.10.0", "0.0.1", "0.0.2"}, want: []int{0, 2, 3},
		},
		{
			name:   "no release, whichever of the two versions comes first",
			values: []string{"0.0.2", "0.0.1"}, want: []int{0, 1},
		},
		{name: "no release, a lone site not yet at the next", values: []string{"0.10.0", "0.0.1"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			set := versioned(tt.values)

			var want []manifest.Site
			for _, i := range tt.want {
				want = append(want, set.Sites[i])
			}

			if got := set.Forbidding(tt.base, semver.MustParse("0.10.0")); !slices.Equal(got, want) {
				t.Errorf("Forbidding = %v, want %v", got, want)
			}
		})
	}
}

// TestStanding: what the drift gate finds, with and without a release
// behind the tree and one called for ahead of it.
func TestStanding(t *testing.T) {
	t.Parallel()

	released, called := semver.MustParse("0.9.0"), semver.MustParse("0.10.0")

	for _, tt := range []struct {
		name       string
		base, next *semver.Version
		values     []string
		want       manifest.Standing
		refusal    string
	}{
		{name: "no mirrors", base: released, next: called, want: "no-mirrors"},
		{name: "no mirrors and no release", want: "no-mirrors"},
		{
			name: "no release, one common version", next: called,
			values: []string{"0.0.1", "0.0.1"}, want: "agreement-only",
		},
		{
			name: "no release, a common version and the next", next: called, values: []string{"0.0.1", "0.10.0"},
			refusal: `manifest: mirrors disagree — f f0 = "0.0.1", but f f1 = "0.10.0"; ` +
				"a disagreeing mirror is evidence of a broken earlier release, not something to repair here",
		},
		{
			name: "every mirror at the last release", base: released, next: called,
			values: []string{"0.9.0", "0.9.0"}, want: "ok",
		},
		{
			name: "every mirror at the release the range calls for", base: released, next: called,
			values: []string{"0.10.0", "0.10.0"}, want: "pending",
		},
		{
			name: "an interrupted rewrite", base: released, next: called, values: []string{"0.9.0", "0.10.0"},
			refusal: `manifest: mirrors do not carry "0.9.0": f f1 = "0.10.0"`,
		},
		{
			name: "a third version", base: released, next: called, values: []string{"0.8.0", "0.9.0"},
			refusal: `manifest: mirrors do not carry "0.9.0": f f0 = "0.8.0"`,
		},
		{
			name: "ahead of a range that releases nothing", base: released, values: []string{"0.10.0"},
			refusal: `manifest: mirrors do not carry "0.9.0": f f0 = "0.10.0"`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			set := versioned(tt.values)

			got, err := set.Standing(tt.base, tt.next)

			refusal := ""
			if err != nil {
				refusal = err.Error()
			}

			if got != tt.want || refusal != tt.refusal {
				t.Errorf("Standing = %q, %q; want %q, %q", got, refusal, tt.want, tt.refusal)
			}
		})
	}
}

func TestCheck(t *testing.T) {
	set, err := manifest.Detect(tree(t, map[string]string{
		"Cargo.toml": workspaceToml, "CITATION.cff": citationCff,
	}))
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}

	if cerr := set.Check("0.9.0"); cerr != nil {
		t.Errorf("Check(0.9.0) = %v, want pass", cerr)
	}

	cerr := set.Check("0.10.0")
	if cerr == nil || !strings.Contains(cerr.Error(), "workspace.package.version") {
		t.Errorf("Check(0.10.0) = %v, want every wrong mirror named", cerr)
	}
}

func TestRewrite(t *testing.T) {
	dir := tree(t, map[string]string{"Cargo.toml": workspaceToml, "CITATION.cff": citationCff})

	set, err := manifest.Detect(dir)
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}

	files, err := set.Rewrite("0.10.0", "2026-08-18")
	if err != nil {
		t.Fatalf("Rewrite: %v", err)
	}

	if got := strings.Join(files, " "); got != "CITATION.cff Cargo.toml" {
		t.Errorf("files = %q", got)
	}

	cargo := read(t, dir, "Cargo.toml")

	for _, tc := range []struct {
		name, needle string
		want         bool
	}{
		{name: "the workspace version moved", needle: "version = \"0.10.0\" # the mirrored version", want: true},
		{
			name:   "the inline internal constraint moved",
			needle: "demo-core = { path = \"crates/core\", version = \"0.10.0\" }",
			want:   true,
		},
		{name: "the sub-table internal constraint moved", needle: "version = \"0.10.0\"\n", want: true},
		{
			name:   "the external dependency did not move",
			needle: "serde = { version = \"0.9.0\", features = [\"derive\"] }",
			want:   true,
		},
		{
			name:   "the version-less path dependency is untouched",
			needle: "local-tool = { path = \"tools/local\" }",
			want:   true,
		},
		{name: "comments survive", needle: "# workspace manifest", want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(cargo, tc.needle) != tc.want {
				t.Errorf("Cargo.toml contains %q = %v, want %v\n%s", tc.needle, !tc.want, tc.want, cargo)
			}
		})
	}

	want := "cff-version: 1.2.0\ntitle: demo\nversion: 0.10.0\ndate-released: 2026-08-18\n"
	if citation := read(t, dir, "CITATION.cff"); citation != want {
		t.Errorf("CITATION.cff = %q, want %q", citation, want)
	}

	t.Run("safe to repeat", func(t *testing.T) {
		again, err := manifest.Detect(dir)
		if err != nil {
			t.Fatalf("Detect: %v", err)
		}

		if _, err := again.Rewrite("0.10.0", "2026-08-18"); err != nil {
			t.Fatalf("a re-run of the same rewrite was refused: %v", err)
		}
	})
}

func TestFiles(t *testing.T) {
	set, err := manifest.Detect(tree(t, map[string]string{
		"Cargo.toml": workspaceToml, "CITATION.cff": citationCff,
	}))
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}

	if got := strings.Join(set.Files(), " "); got != "CITATION.cff Cargo.toml" {
		t.Errorf("Files = %q", got)
	}
}
