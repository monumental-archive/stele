// The board form with --published (stele#418): measure over the board
// as published, then name every cell on which the two disagree. The
// fixture's forge measures nothing, so every cell a run publishes is
// grey — which is exactly what makes a published LEVEL the one state a
// run here cannot reproduce, and so the one it goes red over.

package levelcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
)

// publishedBoard is the board a previous run published, over the same
// fixture org.
func publishedBoard(t *testing.T, e *levelEnv) string {
	t.Helper()

	dir := filepath.Join(t.TempDir(), "published")

	var stdout, stderr bytes.Buffer

	if got := e.run(
		t.Context(), []string{"level", "--org", "acme", "--out-dir", dir}, &stdout, &stderr,
	); got != command.ExitOK {
		t.Fatalf("publishing the fixture board = %d\nstderr: %s", got, stderr.String())
	}

	return dir
}

func writeCellFile(t *testing.T, path, content string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// driftIn is each cell a run named as drift, in order.
func driftIn(said string) []string {
	var named []string

	for line := range strings.Lines(said) {
		if d, ok := strings.CutPrefix(line, "level: drift: "); ok {
			named = append(named, strings.TrimSuffix(d, "\n"))
		}
	}

	return named
}

// TestLevelBoardComparesThePublishedBoard: each row a published board
// built in the test, the verb run over it, and the exit and findings
// it must give. The first row is the one that fails before this
// change, when --published was an unknown flag (exit 2).
func TestLevelBoardComparesThePublishedBoard(t *testing.T) {
	const proven = `{"schemaVersion":1,"label":"SLSA Source","message":"L3","color":"brightgreen"}` + "\n"

	for _, tt := range []struct {
		name string
		// published returns the published board's directory.
		published func(t *testing.T, e *levelEnv) string
		code      int
		drift     []string
		// says is another line the run must print.
		says  string
		check func(t *testing.T, published, measured string)
	}{
		{
			name:      "identical boards",
			published: publishedBoard,
			code:      command.ExitOK,
		},
		{
			name: "a measured cell never published",
			published: func(t *testing.T, e *levelEnv) string {
				t.Helper()

				dir := publishedBoard(t, e)
				for _, suffix := range []string{".report.json", ".shield.json"} {
					if err := os.Remove(cellPath(dir, "widget", "build", suffix)); err != nil {
						t.Fatal(err)
					}
				}

				return dir
			},
			code:  command.ExitRefused,
			drift: []string{"widget build: measured, never published"},
		},
		{
			name: "a differing cell names both messages",
			published: func(t *testing.T, e *levelEnv) string {
				t.Helper()

				dir := publishedBoard(t, e)
				writeCellFile(t, cellPath(dir, "widget", "build", ".shield.json"),
					`{"schemaVersion":1,"label":"SLSA Build","message":"stale","color":"lightgrey"}`+"\n")

				return dir
			},
			code:  command.ExitRefused,
			drift: []string{"widget build: published stale, measured unmeasured"},
		},
		{
			name: "a published cell outside the population",
			published: func(t *testing.T, e *levelEnv) string {
				t.Helper()

				dir := publishedBoard(t, e)
				writeCellFile(t, cellPath(dir, "retired", "build", ".shield.json"), proven)
				writeCellFile(t, cellPath(dir, "retired", "build", ".report.json"), "{}")

				return dir
			},
			code:  command.ExitRefused,
			drift: []string{"retired build: published, outside the declared population"},
		},
		{
			name: "a previously judged cell that cannot be judged",
			published: func(t *testing.T, e *levelEnv) string {
				t.Helper()

				dir := publishedBoard(t, e)
				writeCellFile(t, cellPath(dir, "widget", "source", ".shield.json"), proven)

				return dir
			},
			code: command.ExitBlind,
			says: "level: widget source: lowered\n",
			check: func(t *testing.T, published, measured string) {
				t.Helper()

				const grey = `{"schemaVersion":1,"label":"SLSA Source","message":"unmeasured","color":"lightgrey"}` + "\n"

				for dir, want := range map[string]string{published: proven, measured: grey} {
					if got := clitest.MustRead(t, cellPath(dir, "widget", "source", ".shield.json")); got != want {
						t.Errorf("%s holds %s, want %s", dir, got, want)
					}
				}
			},
		},
		{
			name: "a cell that cannot be judged beside one that differs",
			published: func(t *testing.T, e *levelEnv) string {
				t.Helper()

				dir := publishedBoard(t, e)
				writeCellFile(t, cellPath(dir, "widget", "source", ".shield.json"), proven)
				writeCellFile(t, cellPath(dir, "widget", "build", ".shield.json"),
					`{"schemaVersion":1,"label":"SLSA Build","message":"stale","color":"lightgrey"}`+"\n")

				return dir
			},
			code:  command.ExitBlind,
			drift: []string{"widget build: published stale, measured unmeasured"},
			says:  "level: widget source: lowered\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := levelWorld(t, &levelForge{repos: []string{"widget"}}, nil)

			published := tt.published(t, e)
			measured := filepath.Join(t.TempDir(), "measured")

			var stdout, stderr bytes.Buffer

			got := e.run(t.Context(), []string{"level", "--org", "acme", "--out-dir", measured, "--published", published},
				&stdout, &stderr)
			if got != tt.code {
				t.Fatalf("Run = %d, want %d\nstdout: %s\nstderr: %s", got, tt.code, stdout.String(), stderr.String())
			}

			if named := driftIn(stdout.String()); !slices.Equal(named, tt.drift) {
				t.Errorf("named as drift %q, want %q:\n%s", named, tt.drift, stdout.String())
			}

			if !strings.Contains(stdout.String(), tt.says) {
				t.Errorf("stdout does not say %q:\n%s", tt.says, stdout.String())
			}

			if tt.check != nil {
				tt.check(t, published, measured)
			}
		})
	}
}

// TestOneDirectoryIsSpelledManyWays: two paths are one board by where
// they lead, and a path the run cannot place is no board it knows.
func TestOneDirectoryIsSpelledManyWays(t *testing.T) {
	here := t.TempDir()
	t.Chdir(here)

	for _, tt := range []struct {
		a, b string
		want bool
	}{
		{"board", "./board/", true},
		{"board", "published", false},
		{"published", "board", false},
	} {
		if got := samePath(tt.a, tt.b); got != tt.want {
			t.Errorf("samePath(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}

	if err := os.Remove(here); err != nil {
		t.Fatal(err)
	}

	for _, tt := range [][2]string{{"board", "published"}, {"/board", "board"}, {"board", "/board"}} {
		if samePath(tt[0], tt[1]) {
			t.Errorf("samePath(%q, %q) with no working directory: want no answer read as one place", tt[0], tt[1])
		}
	}
}

// TestLevelBoardGoesWhereItIsRun: a board published into the working
// directory is compared with nothing when no published board is named.
func TestLevelBoardGoesWhereItIsRun(t *testing.T) {
	policy := boardPolicy(t, `"population": {"repositories": [
	  {"repo": "widget", "tracks": ["build"], "reason": "one cell"}
	]},`)

	golden, err := filepath.Abs(filepath.Join("testdata", "level-said", "board.golden"))
	if err != nil {
		t.Fatal(err)
	}

	t.Chdir(t.TempDir())

	e := levelWorld(t, &levelForge{}, nil)
	args := []string{"level", "--repo", "acme/widget", "--policy", policy, "--out-dir", "."}

	clitest.Said(t, clitest.RanIn(t.Context(), e.Env, e.over, args), golden)
}

// TestLevelBoardCompareRefusals: the comparison's own guards — a
// directory compared with itself, and a measured directory that
// already holds another run's cells.
func TestLevelBoardCompareRefusals(t *testing.T) {
	e := levelWorld(t, &levelForge{repos: []string{"widget"}}, nil)

	published := publishedBoard(t, e)

	busy := t.TempDir()
	writeCellFile(t, filepath.Join(busy, "stray"), "")

	for _, tt := range []struct {
		name string
		args []string
		code int
		says string
	}{
		{
			name: "one directory twice",
			args: []string{"level", "--org", "acme", "--out-dir", published, "--published", published + "/."},
			code: command.ExitUsage,
			says: "--published and --out-dir are one directory",
		},
		{
			name: "a measured directory that is not empty",
			args: []string{"level", "--org", "acme", "--out-dir", busy, "--published", published},
			code: command.ExitUsage,
			says: "the directory to seed is not empty",
		},
		{
			name: "a published board that cannot be read",
			args: []string{
				"level", "--org", "acme", "--out-dir", filepath.Join(t.TempDir(), "m"),
				"--published", filepath.Join(busy, "stray"),
			},
			code: command.ExitIO,
			says: "level: board: reading",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			if got := e.run(t.Context(), tt.args, &stdout, &stderr); got != tt.code {
				t.Fatalf("Run = %d, want %d\nstderr: %s", got, tt.code, stderr.String())
			}

			if !strings.Contains(stderr.String(), tt.says) {
				t.Errorf("stderr = %q, want it to say %q", stderr.String(), tt.says)
			}
		})
	}
}
