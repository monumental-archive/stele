// `derive subjects`' surface: every usage guard, every refusal, and the
// placement — stdout and the named files carry the engine's bytes, and
// a refused set leaves no file behind. The fixtures and goldens are
// internal/release's, written by the canon's own shell blocks.

package derivecmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

const subjectsFixtures = "../../release/testdata/subjects"

// subjectsPolicy declares every fixture class's subject shape: the
// classes are the policy's, never the CLI's (stele#442).
var subjectsPolicy = filepath.Join(subjectsFixtures, "policy.json")

// plannedFile writes a planned-legs document and returns its path.
func plannedFile(t *testing.T, body string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "expected.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func readGolden(t *testing.T, rel string) string {
	t.Helper()

	b, err := os.ReadFile(filepath.Join(subjectsFixtures, rel))
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

func TestDeriveSubjectsFileClass(t *testing.T) {
	t.Parallel()

	out := t.TempDir()
	subjects := filepath.Join(out, "subjects")
	legs := filepath.Join(out, "legs")

	var stdout, stderr bytes.Buffer

	code := runDeriveIn(t, newDeriveTestEnv(t), []string{
		"subjects", "--policy", subjectsPolicy, "--class", "go-binary",
		"--expected", filepath.Join(subjectsFixtures, "go", "expected.json"),
		"--dir", filepath.Join(subjectsFixtures, "go", "assets"),
		"--subjects-out", subjects, "--leg-subjects-out", legs,
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("exit %d, stderr: %s", code, stderr.String())
	}

	want := readGolden(t, "go/subjects.golden")
	if stdout.String() != want {
		t.Errorf("stdout:\n%s\nwant:\n%s", stdout.String(), want)
	}

	for path, golden := range map[string]string{subjects: "go/subjects.golden", legs: "go/leg-subjects.golden"} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		if w := readGolden(t, golden); string(got) != w {
			t.Errorf("%s:\n%s\nwant:\n%s", filepath.Base(path), got, w)
		}
	}
}

func TestDeriveSubjectsPgrxClass(t *testing.T) {
	t.Parallel()

	legs := filepath.Join(t.TempDir(), "legs")

	var stdout, stderr bytes.Buffer

	code := runDeriveIn(t, newDeriveTestEnv(t), []string{
		"subjects", "--policy", subjectsPolicy, "--class", "pgrx-extension",
		"--expected", filepath.Join(subjectsFixtures, "pgrx", "expected.json"),
		"--dir", filepath.Join(subjectsFixtures, "pgrx", "assets"),
		"--leg-subjects-out", legs,
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("exit %d, stderr: %s", code, stderr.String())
	}

	if want := readGolden(t, "pgrx/subjects.golden"); stdout.String() != want {
		t.Errorf("stdout:\n%s\nwant:\n%s", stdout.String(), want)
	}

	got, err := os.ReadFile(legs)
	if err != nil {
		t.Fatal(err)
	}

	if want := readGolden(t, "pgrx/leg-subjects.golden"); string(got) != want {
		t.Errorf("legs:\n%s\nwant:\n%s", got, want)
	}
}

func TestDeriveSubjectsRegistryClass(t *testing.T) {
	t.Parallel()

	registry := filepath.Join(t.TempDir(), "registry")

	var stdout, stderr bytes.Buffer

	code := runDeriveIn(t, newDeriveTestEnv(t), []string{
		"subjects", "--policy", subjectsPolicy, "--class", "pgrx-extension-image",
		"--expected", filepath.Join(subjectsFixtures, "images", "expected.json"),
		"--dir", filepath.Join(subjectsFixtures, "images", "digests"),
		"--registry-subjects-out", registry,
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("exit %d, stderr: %s", code, stderr.String())
	}

	want := readGolden(t, "images/registry-subjects.golden")
	if stdout.String() != want {
		t.Errorf("stdout:\n%s\nwant:\n%s", stdout.String(), want)
	}

	got, err := os.ReadFile(registry)
	if err != nil {
		t.Fatal(err)
	}

	if string(got) != want {
		t.Errorf("registry file:\n%s\nwant:\n%s", got, want)
	}
}

func TestDeriveSubjectsUsage(t *testing.T) {
	t.Parallel()

	goDir := filepath.Join(subjectsFixtures, "go", "assets")
	goPlan := filepath.Join(subjectsFixtures, "go", "expected.json")

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no policy", []string{"--class", "go-binary", "--expected", goPlan, "--dir", goDir}, "--policy is required"},
		{"no class", []string{"--policy", subjectsPolicy, "--expected", goPlan, "--dir", goDir}, "--class is required"},
		{
			"no planned legs",
			[]string{"--policy", subjectsPolicy, "--class", "go-binary", "--dir", goDir},
			"--expected is required",
		},
		{
			"no directory",
			[]string{"--policy", subjectsPolicy, "--class", "go-binary", "--expected", goPlan},
			"--dir is required",
		},
		{
			"a stray argument",
			[]string{"--policy", subjectsPolicy, "--class", "go-binary", "--expected", goPlan, "--dir", goDir, "extra"},
			`unexpected argument "extra"`,
		},
		{"an unknown flag", []string{"--pattern", "*.tar.gz"}, "flag provided but not defined: -pattern"},
		{
			"an undeclared class",
			[]string{"--policy", subjectsPolicy, "--class", "wasm-npm", "--expected", goPlan, "--dir", goDir},
			`class "wasm-npm" is not declared in ` + subjectsPolicy + `'s evidence.classes`,
		},
		{
			"a class declared with no subjects",
			[]string{"--policy", subjectsPolicy, "--class", "oci-image", "--expected", goPlan, "--dir", goDir},
			"evidence.classes.oci-image in " + subjectsPolicy + " declares no subjects — " +
				"what its build leaves behind is declared, never assumed",
		},
		{
			"a policy that cannot be read",
			[]string{"--policy", "absent.json", "--class", "go-binary", "--expected", goPlan, "--dir", goDir},
			"open absent.json: no such file or directory",
		},
		{
			"a policy that does not load",
			[]string{"--policy", goPlan, "--class", "go-binary", "--expected", goPlan, "--dir", goDir},
			": policy: jsonx: decode:",
		},
		{
			"registry lines asked of a file class",
			[]string{
				"--policy", subjectsPolicy, "--class", "go-binary", "--expected", goPlan, "--dir", goDir,
				"--registry-subjects-out", "x",
			},
			"--registry-subjects-out: go-binary ships files, not registry subjects",
		},
		{
			"file lines asked of a registry class",
			[]string{
				"--policy", subjectsPolicy, "--class", "pgrx-extension-image", "--expected", goPlan, "--dir", goDir,
				"--leg-subjects-out", "x",
			},
			"pgrx-extension-image publishes to a registry; its lines are --registry-subjects-out",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			args := append([]string{"subjects"}, tc.args...)
			if code := runDeriveIn(t, newDeriveTestEnv(t), args, &stdout, &stderr); code != command.ExitUsage {
				t.Errorf("exit %d, want %d (stderr: %s)", code, command.ExitUsage, stderr.String())
			}

			if !strings.Contains(stderr.String(), tc.want) {
				t.Errorf("stderr %q lacks %q", stderr.String(), tc.want)
			}

			if stdout.Len() != 0 {
				t.Errorf("stdout carried %q on a usage error", stdout.String())
			}
		})
	}
}

func TestDeriveSubjectsRefusals(t *testing.T) {
	t.Parallel()

	goDir := filepath.Join(subjectsFixtures, "go", "assets")
	pgrxDir := filepath.Join(subjectsFixtures, "pgrx", "assets")
	imgDir := filepath.Join(subjectsFixtures, "images", "digests")

	for _, tc := range []struct {
		name, class, planned, dir, want string
	}{
		{
			"planned legs that cannot be read", "go-binary", "", goDir,
			"derive subjects: reading the planned legs (--expected):",
		},
		{
			"planned legs that are not a list", "go-binary", `{"include":[]}`, goDir,
			"are not a JSON list of strings",
		},
		{
			"a null planned leg", "go-binary", `["linux-amd64",null]`, goDir,
			"planned leg 1 in",
		},
		{
			"an empty leg list", "go-binary", `[]`, goDir,
			"the plan names no targets — a release that builds nothing is not a release",
		},
		{
			"an empty major list", "pgrx-extension-image", `[]`, imgDir,
			"the plan names no majors — a release that publishes nothing is not a release",
		},
		{
			"a pgrx cell not shaped for its class", "pgrx-extension", `["16"]`, pgrxDir,
			`planned cell "16" does not match ^(?P<major>\d+)-(?P<arch>[a-z0-9_]+)$`,
		},
		{
			"a leg the directory does not hold", "go-binary", `["linux-amd64","windows-amd64"]`, goDir,
			"expected exactly one archive for windows-amd64 (*-windows-amd64.tar.gz), found 0",
		},
		{
			"a major the digests do not cover", "pgrx-extension-image", `["16","17","18","19"]`, imgDir,
			"3 image digests for 4 planned majors; refusing a partial set: no digest for major 19",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			planned := filepath.Join(t.TempDir(), "absent.json")
			if tc.planned != "" {
				planned = plannedFile(t, tc.planned)
			}

			outDir := t.TempDir()
			subjectsOut := filepath.Join(outDir, "subjects")

			args := []string{"subjects", "--policy", subjectsPolicy, "--class", tc.class, "--expected", planned, "--dir", tc.dir}
			if tc.class == "pgrx-extension-image" {
				args = append(args, "--registry-subjects-out", subjectsOut)
			} else {
				args = append(args, "--subjects-out", subjectsOut)
			}

			var stdout, stderr bytes.Buffer

			if code := runDeriveIn(t, newDeriveTestEnv(t), args, &stdout, &stderr); code != command.ExitRefused {
				t.Errorf("exit %d, want %d (stderr: %s)", code, command.ExitRefused, stderr.String())
			}

			if !strings.Contains(stderr.String(), tc.want) {
				t.Errorf("stderr %q lacks %q", stderr.String(), tc.want)
			}

			if stdout.Len() != 0 {
				t.Errorf("stdout carried %q on a refusal", stdout.String())
			}

			if _, err := os.Stat(subjectsOut); !os.IsNotExist(err) {
				t.Errorf("a refused set left %s behind (stat: %v)", subjectsOut, err)
			}
		})
	}
}

func TestDeriveSubjectsPlacementFailures(t *testing.T) {
	t.Parallel()

	goArgs := []string{
		"subjects", "--policy", subjectsPolicy, "--class", "go-binary",
		"--expected", filepath.Join(subjectsFixtures, "go", "expected.json"),
		"--dir", filepath.Join(subjectsFixtures, "go", "assets"),
	}

	t.Run("a file that cannot be written", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer

		bad := filepath.Join(t.TempDir(), "missing", "subjects")

		code := runDeriveIn(
			t, newDeriveTestEnv(t), append(append([]string{}, goArgs...), "--subjects-out", bad), &stdout, &stderr,
		)
		if code != command.ExitRefused {
			t.Errorf("exit %d, want %d", code, command.ExitRefused)
		}

		want := "derive subjects: writing the lines: --subjects-out: open " + bad
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr %q lacks %q", stderr.String(), want)
		}
	})

	t.Run("a broken stdout", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer

		if code := runDeriveIn(t, newDeriveTestEnv(t), goArgs, clitest.FailWriter{}, &stderr); code != command.ExitIO {
			t.Errorf("exit %d, want %d (stderr: %s)", code, command.ExitIO, stderr.String())
		}
	})
}

// TestDeriveSubjectsNamesTheOutputItCouldNotPlace: each output is refused
// by its own flag.
func TestDeriveSubjectsNamesTheOutputItCouldNotPlace(t *testing.T) {
	t.Parallel()

	gone := filepath.Join(t.TempDir(), "gone", "lines")

	for flag, args := range map[string][]string{
		"--leg-subjects-out": {
			"--class", "go-binary", "--expected", filepath.Join(subjectsFixtures, "go", "expected.json"),
			"--dir", filepath.Join(subjectsFixtures, "go", "assets"),
		},
		"--registry-subjects-out": {
			"--class", "pgrx-extension-image", "--expected", filepath.Join(subjectsFixtures, "images", "expected.json"),
			"--dir", filepath.Join(subjectsFixtures, "images", "digests"),
		},
	} {
		t.Run(flag, func(t *testing.T) {
			t.Parallel()

			args = append([]string{"derive", "subjects", "--policy", subjectsPolicy, flag, gone}, args...)
			got := newDeriveTestEnv(t).ran(t, args)
			want := clitest.Ran{
				Code:   command.ExitRefused,
				Stderr: "derive subjects: writing the lines: " + flag + ": open " + gone + ": no such file or directory\n",
			}

			if got != want {
				t.Errorf("%+v, want %+v", got, want)
			}
		})
	}
}
