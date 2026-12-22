// How the level commands fail (stele#592): an interrupted run states no
// level and publishes none, an output that cannot be written says why,
// and each refusal past the flags has its code and its words.

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/board"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/level"
	"github.com/monumental-archive/stele/internal/verify"
)

const interruptedLine = "stele: interrupted before the run could finish\n"

// interruptingForge is a forge the run is interrupted while reading:
// at the named repository's releases, or at the listing for "".
type interruptingForge struct {
	levelForge

	at        string
	interrupt context.CancelFunc
}

func (f *interruptingForge) ListRepos(ctx context.Context, org string) ([]gh.Repo, error) {
	if f.at == "" {
		f.interrupt()

		return nil, fmt.Errorf("reading the forge: %w", ctx.Err())
	}

	return f.levelForge.ListRepos(ctx, org)
}

func (f *interruptingForge) ReleaseTags(ctx context.Context, owner, repo string) ([]string, error) {
	if repo == f.at {
		f.interrupt()

		return nil, fmt.Errorf("reading the forge: %w", ctx.Err())
	}

	return f.levelForge.ReleaseTags(ctx, owner, repo)
}

// interruptedRun runs args over a forge that interrupts it at the named
// repository, and holds what every interrupted run owes: exit 4, and
// the one line last on stderr. It returns stdout.
func interruptedRun(t *testing.T, at string, args ...string) string {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var stdout, stderr bytes.Buffer

	forge := &interruptingForge{at: at, interrupt: cancel}
	forge.repos = []string{"gadget", "sprocket", "widget"}

	e := levelEnv(t, forge, nil)
	e.stdout, e.stderr = &stdout, &stderr

	if code := run(ctx, e, args); code != exitBlind {
		t.Fatalf("run = %d, want %d\nstdout: %s\nstderr: %s", code, exitBlind, stdout.String(), stderr.String())
	}

	if !strings.HasSuffix(stderr.String(), interruptedLine) {
		t.Fatalf("stderr = %q, want it to end %q", stderr.String(), interruptedLine)
	}

	return stdout.String()
}

// TestAnInterruptedLevelStatesNone: what the run was stopped before
// reading is not evidence, so there is no report and no shield.
func TestAnInterruptedLevelStatesNone(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, at string
		subject  []string
	}{
		{name: "one repository", at: "widget", subject: []string{"--repo", "acme/widget"}},
		{name: "an organisation's member", at: "widget", subject: []string{"--org", "acme"}},
		{name: "an organisation's listing", subject: []string{"--org", "acme"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			shield := filepath.Join(t.TempDir(), "shield.json")
			args := append([]string{"level", "build", "--json", "--shield", shield}, tt.subject...)

			if stdout := interruptedRun(t, tt.at, args...); stdout != "" {
				t.Errorf("an interrupted run wrote a report:\n%s", stdout)
			}

			if exists(t, shield) {
				t.Error("an interrupted run wrote a shield")
			}
		})
	}
}

// TestAnInterruptedBoardPublishesNothingMore: over a board of three
// cells, the one being measured is not published, nor any after it, and
// nothing is pruned. A cell published before the interrupt stands.
func TestAnInterruptedBoardPublishesNothingMore(t *testing.T) {
	t.Parallel()

	policy := boardPolicy(t, `"population": {"repositories": [
	  {"repo": "gadget", "tracks": ["build"], "reason": "one cell"},
	  {"repo": "sprocket", "tracks": ["build"], "reason": "one cell"},
	  {"repo": "widget", "tracks": ["build"], "reason": "one cell"}
	]},`)

	for _, tt := range []struct {
		name, at string
		stand    []string
	}{
		{name: "at the listing"},
		{name: "at the first cell", at: "gadget"},
		{name: "at the second cell", at: "sprocket", stand: []string{"gadget"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			writeCellFile(t, cellPath(dir, "retired", "build", ".shield.json"),
				`{"schemaVersion":1,"label":"SLSA Build","message":"L3","color":"brightgreen"}`)

			interruptedRun(t, tt.at, "level", "--org", "acme", "--policy", policy, "--out-dir", dir)

			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}

			held := make([]string, 0, len(entries))
			for _, entry := range entries {
				held = append(held, entry.Name())
			}

			// The retired cell is no longer in the population, and only
			// a run that finished may remove it.
			want := slices.Sorted(slices.Values(append([]string{"retired"}, tt.stand...)))
			if !slices.Equal(held, want) {
				t.Errorf("the board holds %v, want %v", held, want)
			}
		})
	}
}

// TestALevelThatCannotWriteItsOutputSaysWhy: exit 3, and one line that
// says how the output failed.
func TestALevelThatCannotWriteItsOutputSaysWhy(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		args []string
	}{
		{name: "a track", args: []string{"level", "build", "--repo", "acme/widget"}},
		{name: "the board", args: []string{"level", "--repo", "acme/widget", "--out-dir", t.TempDir()}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stderr bytes.Buffer

			code := runIn(t, levelEnv(t, &levelForge{}, nil), tt.args, failWriterI{}, &stderr)
			if code != exitIO || stderr.String() != "sink closed\n" {
				t.Fatalf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), exitIO, "sink closed\n")
			}
		})
	}
}

// TestLevelStreamGuards fails each write the commands make, in turn.
func TestLevelStreamGuards(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		args []string
	}{
		{name: "a track", args: []string{"level", "build", "--repo", "acme/widget"}},
		{name: "a track as json", args: []string{"level", "build", "--repo", "acme/widget", "--json"}},
		{name: "a usage refusal", args: []string{"level", "build"}},
		{name: "the board", args: []string{"level", "--repo", "acme/widget", "--out-dir", t.TempDir()}},
		{name: "the board's usage refusal", args: []string{"level", "--out-dir", t.TempDir()}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			sweepIn(t, levelEnv(t, &levelForge{}, nil), tt.args)
		})
	}
}

// TestLevelWithoutGit: a run that reads source history and has no git
// refuses before it measures anything.
func TestLevelWithoutGit(t *testing.T) {
	t.Setenv("PATH", t.TempDir())

	for _, tt := range []struct {
		name string
		args []string
		says string
	}{
		{
			name: "the source track", args: []string{"level", "source", "--repo", "acme/widget"},
			says: "stele level source: gitfetch: git is not installed",
		},
		{
			name: "the board", args: []string{"level", "--repo", "acme/widget", "--out-dir", t.TempDir()},
			says: "stele level: gitfetch: git is not installed",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			code := runIn(t, levelEnv(t, &levelForge{}, nil), tt.args, &stdout, &stderr)
			if code != exitUsage || !strings.HasPrefix(stderr.String(), tt.says) || stdout.Len() != 0 {
				t.Fatalf("exit = %d, stdout %q, stderr %q, want %d and %q",
					code, stdout.String(), stderr.String(), exitUsage, tt.says)
			}
		})
	}
}

// TestBoardVerdict: a kept cell outranks drift, and both are named.
func TestBoardVerdict(t *testing.T) {
	t.Parallel()

	const (
		drift = "stele level: 2 cell(s) on the published board disagree with the measurement\n"
		stood = "stele level: 1 cell(s) were judged before and cannot be judged now;" +
			" the published judgments stand — investigate\n"
	)

	for _, tt := range []struct {
		name          string
		kept, drifted int
		want          int
		stderr        string
	}{
		{name: "neither", want: exitOK},
		{name: "drift", drifted: 2, want: exitRefused, stderr: drift},
		{name: "a kept cell", kept: 1, want: exitBlind, stderr: stood},
		{name: "both", kept: 1, drifted: 2, want: exitBlind, stderr: drift + stood},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stderr bytes.Buffer

			code := conclude(t.Context(), &stderr, boardVerdict(tt.kept, tt.drifted))
			if code != tt.want || stderr.String() != tt.stderr {
				t.Fatalf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), tt.want, tt.stderr)
			}
		})
	}
}

// TestBoardThatCannotBeRead: the two passes over a board already on
// disk each fail as an output failure, with the board's own words
// in the run's log.
func TestBoardThatCannotBeRead(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	b := board.Board{Dir: file}

	for _, tt := range []struct {
		name string
		pass func(out *latch) error
	}{
		{name: "prune", pass: func(out *latch) error { return (&boardArgs{org: "acme"}).prune(b, plan{}, out) }},
		{name: "compare", pass: func(out *latch) error {
			_, err := (&boardArgs{published: file}).compare(b, out)

			return err
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var log, stderr bytes.Buffer

			code := conclude(t.Context(), &stderr, tt.pass(&latch{w: &log}))
			if code != exitIO || !strings.HasPrefix(log.String(), "level: board: ") || stderr.Len() != 0 {
				t.Fatalf("exit = %d, log %q, stderr %q, want %d and the board's own words logged",
					code, log.String(), stderr.String(), exitIO)
			}
		})
	}
}

// TestMeasurerRefusals: each way the cryptographic boundary can be
// missing, in the words the run logs.
func TestMeasurerRefusals(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		lose func(e *env)
		want string
	}{
		{
			name: "no trusted root", lose: (*env).withoutTrust,
			want: "no trust material could be resolved: no root",
		},
		{
			name: "no verifier",
			lose: func(e *env) {
				e.newBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return nil, errors.New("bad root") }
			},
			want: "the verifier could not be built: bad root",
		},
		{
			name: "a verifier that only gates",
			lose: func(e *env) {
				e.newBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return scriptedBV{}, nil }
			},
			want: "this verifier cannot measure without an identity",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := levelEnv(t, &levelForge{}, nil)
			tt.lose(e)

			if m, err := (&levelArgs{}).measurer(t.Context(), e); err == nil || err.Error() != tt.want || m != nil {
				t.Fatalf("measurer = %v, %v, want nil and %q", m, err, tt.want)
			}
		})
	}
}

// TestCapabilityBoundaryReadsEachWorkflowOnce: every artifact one
// workflow signed asks about the same file, a certificate naming no
// workflow asks about none, and one no subject carried has no answer.
func TestCapabilityBoundaryReadsEachWorkflowOnce(t *testing.T) {
	t.Parallel()

	const (
		uri    = "https://github.com/acme/signer/.github/workflows/sign.yml@refs/heads/main"
		digest = "1111111111111111111111111111111111111111"
	)

	var signed level.Subject

	signed.Cert.BuildSignerURI, signed.Cert.BuildSignerDigest = uri, digest

	forge := &fileForge{files: map[string][]byte{".github/workflows/sign.yml": []byte("jobs: {}\n")}}

	boundary := capabilityBoundary(t.Context(), forge, []level.Subject{signed, signed, {}})

	if tenant, err := boundary(uri, digest); tenant || err != nil {
		t.Errorf("the signer = %v, %v, want a clear boundary", tenant, err)
	}

	if forge.reads != 1 {
		t.Errorf("%d read(s), want 1", forge.reads)
	}

	if _, err := boundary(uri, "2222222222222222222222222222222222222222"); err == nil {
		t.Error("a workflow this run never read was cleared")
	}
}
