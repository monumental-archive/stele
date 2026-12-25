// The plan's own table. Every row is a repository state the release
// path actually reaches, and the two refusals are the states that burn
// something irreversible — an immutable version number, or a set of
// published mirrors. A refusal that does not fire looks exactly like a
// clean release until the tag exists.

package release_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Masterminds/semver/v3"

	"github.com/monumental-archive/stele/internal/derive"
	"github.com/monumental-archive/stele/internal/jsonx"
	"github.com/monumental-archive/stele/internal/release"
)

func version(t *testing.T, s string) *semver.Version {
	t.Helper()

	v, err := semver.StrictNewVersion(s)
	if err != nil {
		t.Fatalf("StrictNewVersion(%q): %v", s, err)
	}

	return v
}

// tree writes the named files into a fresh root and returns it.
func tree(t *testing.T, paths ...string) string {
	t.Helper()

	root := t.TempDir()

	for _, path := range paths {
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(full, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return root
}

// inputs is a releasing plan's inputs, for a row to vary one thing.
func inputs(t *testing.T, root string) *release.Inputs {
	t.Helper()

	return &release.Inputs{
		Root: root, Next: version(t, "0.16.0"), Base: version(t, "0.15.0"),
		TagPrefix: "v", AppliedBump: "minor", RequestedBump: "minor",
		Notes: "## 0.16.0\n", Subject: "chore: release v{version}",
		Branch: "release/next", Staging: "release-staging/next",
	}
}

func TestAssemble(t *testing.T) {
	for _, tc := range []struct {
		name   string
		files  []string
		mutate func(*release.Inputs)
		want   func(*testing.T, *release.Plan)
	}{
		{
			name:  "the release commit carries the mirrors, the changelog and the caller's extras",
			files: []string{"Cargo.toml", "CITATION.cff", "CHANGELOG.md", "Cargo.lock"},
			mutate: func(in *release.Inputs) {
				in.MirrorFiles = []string{"Cargo.toml", "CITATION.cff"}
				in.Changelog = "CHANGELOG.md"
				in.Also = []string{"Cargo.lock"}
			},
			want: func(t *testing.T, p *release.Plan) {
				t.Helper()

				want := []string{"CHANGELOG.md", "CITATION.cff", "Cargo.lock", "Cargo.toml"}
				if strings.Join(p.Commit.Additions, ",") != strings.Join(want, ",") {
					t.Errorf("additions = %v, want %v", p.Commit.Additions, want)
				}

				if len(p.Commit.Deletions) != 0 {
					t.Errorf("deletions = %v, want none", p.Commit.Deletions)
				}

				if p.Commit.Subject != "chore: release v0.16.0" {
					t.Errorf("subject = %q", p.Commit.Subject)
				}
			},
		},
		{
			// A lockfile can be a mirror and an extra at once, and a
			// caller with no changelog names none.
			name:  "a path named twice is carried once, and an unnamed one never",
			files: []string{"Cargo.toml", "Cargo.lock"},
			mutate: func(in *release.Inputs) {
				in.MirrorFiles = []string{"Cargo.lock"}
				in.Also = []string{"Cargo.lock", "", "Cargo.toml"}
			},
			want: func(t *testing.T, p *release.Plan) {
				t.Helper()

				if got := strings.Join(p.Commit.Additions, ","); got != "Cargo.lock,Cargo.toml" {
					t.Errorf("additions = %q, want each path once", got)
				}

				if len(p.Commit.Deletions) != 0 {
					t.Errorf("deletions = %v, want none", p.Commit.Deletions)
				}
			},
		},
		{
			name: "deletions are sorted",
			mutate: func(in *release.Inputs) {
				in.Also = []string{"sql/b.sql", "sql/a.sql"}
			},
			want: func(t *testing.T, p *release.Plan) {
				t.Helper()

				if got := strings.Join(p.Commit.Deletions, ","); got != "sql/a.sql,sql/b.sql" {
					t.Errorf("deletions = %q, want them sorted", got)
				}
			},
		},
		{
			name: "a first release has no base",
			mutate: func(in *release.Inputs) {
				in.Base = nil
			},
			want: func(t *testing.T, p *release.Plan) {
				t.Helper()

				if !p.Release || p.Base != "" {
					t.Errorf("release = %t from base %q, want a release from none", p.Release, p.Base)
				}
			},
		},
		{
			// The old half of a rename: named by the release and gone
			// from the tree, so the commit must carry it as a deletion
			// or the rename never lands.
			name:  "a named path the tree no longer has rides as a deletion",
			files: []string{"CHANGELOG.md"},
			mutate: func(in *release.Inputs) {
				in.Changelog = "CHANGELOG.md"
				in.Also = []string{"sql/ext--0.15.0--next.sql"}
			},
			want: func(t *testing.T, p *release.Plan) {
				t.Helper()

				if len(p.Commit.Deletions) != 1 || p.Commit.Deletions[0] != "sql/ext--0.15.0--next.sql" {
					t.Errorf("deletions = %v, want the vanished path", p.Commit.Deletions)
				}
			},
		},
		{
			name: "a range that releases nothing is a plan, not a refusal",
			mutate: func(in *release.Inputs) {
				in.Next = nil
			},
			want: func(t *testing.T, p *release.Plan) {
				t.Helper()

				switch {
				case p.Release:
					t.Error("a quiet range planned a release")
				case len(p.Refusals) != 0:
					t.Errorf("refusals = %v, want none — a quiet range is no defect", p.Refusals)
				case p.Commit != nil || p.Branch != nil:
					t.Error("a plan that releases nothing carries instructions")
				}
			},
		},
		{
			// The maintenance-branch case: the base is the highest
			// version REACHABLE, so the namespace can carry a higher
			// one this derivation cannot see.
			name: "a name the namespace already carries is refused",
			mutate: func(in *release.Inputs) {
				in.Taken = []*semver.Version{version(t, "0.15.0"), version(t, "0.16.0")}
			},
			want: refusedWith(release.CauseTagTaken, "would name one release twice"),
		},
		{
			name: "mirrors that moved on their own are refused, each named",
			mutate: func(in *release.Inputs) {
				in.MirrorDrift = []string{
					`Cargo.toml package.version = "0.14.7"`, `CITATION.cff version = "0.14.8"`,
				}
			},
			want: refusedWith(release.CauseMirrorDrift,
				`the mirrors carry Cargo.toml package.version = "0.14.7", CITATION.cff version = "0.14.8" `+
					"but the last release is 0.15.0; a mirror that moved on its own is evidence"),
		},
		{
			name: "one mirror that moved on its own is enough",
			mutate: func(in *release.Inputs) {
				in.MirrorDrift = []string{`Cargo.toml package.version = "0.14.7"`}
			},
			want: refusedWith(release.CauseMirrorDrift,
				`the mirrors carry Cargo.toml package.version = "0.14.7" but the last release is 0.15.0`),
		},
		{
			name: "mirrors that disagree before any release are refused, each named",
			mutate: func(in *release.Inputs) {
				in.Base = nil
				in.MirrorDrift = []string{
					`Cargo.toml package.version = "0.0.1"`, `CITATION.cff version = "0.0.2"`,
				}
			},
			want: refusedWith(release.CauseMirrorDrift,
				`the mirrors carry Cargo.toml package.version = "0.0.1", CITATION.cff version = "0.0.2" `+
					"before any release in this namespace, and they do not agree with each other"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := inputs(t, tree(t, tc.files...))
			tc.mutate(in)

			plan, err := release.Assemble(in)
			if err != nil {
				t.Fatalf("Assemble: %v", err)
			}

			tc.want(t, plan)
		})
	}
}

// TestPlanCarriesNoSchema: a plan's version is the version of the stele
// that wrote it (stele#674).
func TestPlanCarriesNoSchema(t *testing.T) {
	t.Parallel()

	plan, err := release.Assemble(inputs(t, tree(t, "Cargo.toml", "CHANGELOG.md")))
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}

	b, err := jsonx.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}

	doc, err := jsonx.DecodeForeign[map[string]jsonx.Raw](b)
	if err != nil {
		t.Fatal(err)
	}

	if number, carried := (*doc)["schema"]; carried {
		t.Fatalf("the encoded plan carries schema %s", number)
	}
}

// The other question: inputs that make a plan impossible to STATE.
// These are errors with no document, where a forbidding tree state is
// a document — "I cannot say" and "the answer is no" are not the same
// answer, and an executor handed the wrong one acts on it.
func TestAssembleInputErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		files  []string
		mutate func(*release.Inputs)
		want   string
	}{
		{
			name: "a subject naming no version",
			mutate: func(in *release.Inputs) {
				in.Subject = "chore: release"
			},
			want: "names no {version}",
		},
		{
			name:  "a directory is not a release commit's content",
			files: []string{"sql/keep"},
			mutate: func(in *release.Inputs) {
				in.Also = []string{"sql"}
			},
			want: "is a directory",
		},
		{
			name: "an absolute path names something no commit can carry",
			mutate: func(in *release.Inputs) {
				in.Also = []string{"/etc/passwd"}
			},
			want: "not a path inside the tree",
		},
		{
			name: "a path climbing out of the tree is the same defect",
			mutate: func(in *release.Inputs) {
				in.Also = []string{"../elsewhere/Cargo.toml"}
			},
			want: "not a path inside the tree",
		},
		{
			// Neither there nor gone: the path runs through a file.
			name:  "a path that cannot be read is neither an addition nor a deletion",
			files: []string{"Cargo.toml"},
			mutate: func(in *release.Inputs) {
				in.Also = []string{"Cargo.toml/nested"}
			},
			want: "release: reading Cargo.toml/nested",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := inputs(t, tree(t, tc.files...))
			tc.mutate(in)

			_, err := release.Assemble(in)
			if err == nil {
				t.Fatalf("Assemble was accepted, want an error mentioning %q", tc.want)
			}

			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Assemble error = %q, want it to mention %q", err, tc.want)
			}
		})
	}
}

// refusedWith asserts a refused plan: the named cause, the detail, and
// no instructions an executor could half-run.
func refusedWith(cause, detail string) func(*testing.T, *release.Plan) {
	return func(t *testing.T, p *release.Plan) {
		t.Helper()

		if p.Release {
			t.Fatal("the plan releases despite the refusal")
		}

		if p.Commit != nil || p.Branch != nil || p.Version != "" {
			t.Error("a refused plan carries instructions — a partial plan is one an executor can half-run")
		}

		for _, r := range p.Refusals {
			if r.Cause == cause && strings.Contains(r.Detail, detail) {
				return
			}
		}

		t.Fatalf("refusals = %+v, want %s naming %q", p.Refusals, cause, detail)
	}
}

// Assemble reads; it never writes. A plan that acted while being
// computed could not be computed twice, which is the property the tag
// leg and the pull-request leg both depend on.
func TestAssembleWritesNothing(t *testing.T) {
	root := tree(t, "Cargo.toml", "CHANGELOG.md")

	before, err := os.ReadFile(filepath.Join(root, "Cargo.toml"))
	if err != nil {
		t.Fatal(err)
	}

	in := inputs(t, root)
	in.MirrorFiles = []string{"Cargo.toml"}
	in.Changelog = "CHANGELOG.md"

	first, err := release.Assemble(in)
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}

	second, err := release.Assemble(in)
	if err != nil {
		t.Fatalf("Assemble twice: %v", err)
	}

	after, err := os.ReadFile(filepath.Join(root, "Cargo.toml"))
	if err != nil {
		t.Fatal(err)
	}

	switch {
	case !bytes.Equal(before, after):
		t.Error("Assemble wrote to the tree")
	case first.Commit.Subject != second.Commit.Subject:
		t.Error("two assemblies of one state disagree")
	}
}

// A nil input set is a caller holding it wrong, not a plan.
func TestAssembleRefusesNoInputs(t *testing.T) {
	if _, err := release.Assemble(nil); err == nil || err.Error() != "release: no inputs" {
		t.Errorf("Assemble(nil) = %v, want the missing inputs said", err)
	}
}

// TestPlanWireShape: the document's own words, spelled as an executor
// reads them. Every key and every cause is what a forge leg branches
// on, so each is held to its literal and never to the constant or the
// tag that writes it.
func TestPlanWireShape(t *testing.T) {
	root := tree(t, "Cargo.toml")

	releasing := inputs(t, root)
	releasing.MirrorFiles = []string{"Cargo.toml", "gone.sql"}
	releasing.Records = []derive.Record{{Path: "api/a.txt", Recorded: 3, Lost: 1}, {Path: "api/b.txt", Recorded: 2}}

	refused := inputs(t, root)
	refused.Taken = []*semver.Version{version(t, "0.16.0")}
	refused.MirrorDrift = []string{"m"}
	refused.Records = []derive.Record{{Path: "api/a.txt", Recorded: 3, Lost: 1}}

	quiet := inputs(t, root)
	quiet.Next = nil

	// A declaration that matched nothing is said, and no declaration is
	// not: the last row carries no key.
	unmatched := inputs(t, root)
	unmatched.Next = nil
	unmatched.Records = []derive.Record{}

	for _, tc := range []struct {
		name string
		in   *release.Inputs
		want string
	}{
		{
			name: "a release", in: releasing,
			want: `{"release":true,"version":"0.16.0","base":"0.15.0","tag":"v0.16.0",` +
				`"bump":{"applied":"minor","requested":"minor","declared":false},` +
				`"records":[{"path":"api/a.txt","recorded":3,"lost":1},{"path":"api/b.txt","recorded":2,"lost":0}],` +
				`"notes":"## 0.16.0\n",` +
				`"commit":{"subject":"chore: release v0.16.0","additions":["Cargo.toml"],"deletions":["gone.sql"]},` +
				`"branch":{"name":"release/next","staging":"release-staging/next"}}`,
		},
		{
			name: "a refusal for each cause", in: refused,
			want: `{"release":false,"refusals":[` +
				`{"cause":"tag-taken","detail":"the namespace already carries 0.16.0, ` +
				`so minting v0.16.0 would name one release twice"},` +
				`{"cause":"mirror-drift","detail":"the mirrors carry m but the last release is 0.15.0; ` +
				`a mirror that moved on its own is evidence"}],` +
				`"records":[{"path":"api/a.txt","recorded":3,"lost":1}]}`,
		},
		{
			name: "a quiet range whose declared records match nothing", in: unmatched,
			want: `{"release":false,"records":[]}`,
		},
		{name: "a quiet range", in: quiet, want: `{"release":false}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := release.Assemble(tc.in)
			if err != nil {
				t.Fatalf("Assemble: %v", err)
			}

			got, err := jsonx.Marshal(plan)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}

			if string(got) != tc.want {
				t.Errorf("plan = %s\nwant   %s", got, tc.want)
			}
		})
	}
}
