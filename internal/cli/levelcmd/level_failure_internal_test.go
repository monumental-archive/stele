// How the level commands fail (stele#592): an interrupted run states no
// level and publishes none, an output that cannot be written says why,
// and each refusal past the flags has its code and its words.

package levelcmd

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
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gh"
	"github.com/monumental-archive/stele/internal/level"
	"github.com/monumental-archive/stele/internal/verify"
)

const interruptedLine = "stele: interrupted before the run could finish\n"

// interruptingReleases is a forge the run is interrupted while reading
// the named repository's releases.
type interruptingReleases struct {
	levelForge

	at        string
	interrupt context.CancelFunc
}

func (f *interruptingReleases) ReleaseTags(ctx context.Context, owner, repo string) ([]string, error) {
	if repo == f.at {
		f.interrupt()

		return nil, fmt.Errorf("reading the forge: %w", ctx.Err())
	}

	return f.levelForge.ReleaseTags(ctx, owner, repo)
}

// interruptedRun runs args over a forge that interrupts it at the named
// repository, or at the listing for "", and holds what every interrupted run owes: exit 4, and
// the one line last on stderr. It returns stdout.
func interruptedRun(t *testing.T, at string, args ...string) string {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var stdout, stderr bytes.Buffer

	var forge gh.Forge = &clitest.InterruptingForge{Interrupt: cancel}

	if at != "" {
		releases := &interruptingReleases{at: at, interrupt: cancel}
		releases.repos = []string{"gadget", "sprocket", "widget"}
		forge = releases
	}

	e := levelWorld(t, forge, nil)

	if code := e.run(ctx, args, &stdout, &stderr); code != command.ExitBlind {
		t.Fatalf("run = %d, want %d\nstdout: %s\nstderr: %s", code, command.ExitBlind, stdout.String(), stderr.String())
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

			code := levelWorld(t, &levelForge{}, nil).run(t.Context(), tt.args, clitest.FailWriter{}, &stderr)
			if code != command.ExitIO || stderr.String() != "sink closed\n" {
				t.Fatalf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), command.ExitIO, "sink closed\n")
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

			levelWorld(t, &levelForge{}, nil).sweep(t, tt.args)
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

			code := levelWorld(t, &levelForge{}, nil).run(t.Context(), tt.args, &stdout, &stderr)
			if code != command.ExitUsage || !strings.HasPrefix(stderr.String(), tt.says) || stdout.Len() != 0 {
				t.Fatalf("exit = %d, stdout %q, stderr %q, want %d and %q",
					code, stdout.String(), stderr.String(), command.ExitUsage, tt.says)
			}
		})
	}
}

// TestBoardVerdict: a lowered cell outranks drift, and both are named.
func TestBoardVerdict(t *testing.T) {
	t.Parallel()

	const (
		drift  = "stele level: 2 cell(s) on the published board disagree with the measurement\n"
		unseen = "stele level: 1 cell(s) say less than they did because this run could not see;" +
			" the board holds what it measured — investigate\n"
	)

	for _, tt := range []struct {
		name    string
		lowered []board.Cell
		drift   []board.Drift
		want    int
		stderr  string
	}{
		{name: "neither", want: command.ExitOK},
		{name: "drift", drift: make([]board.Drift, 2), want: command.ExitRefused, stderr: drift},
		{name: "a lowered cell", lowered: make([]board.Cell, 1), want: command.ExitBlind, stderr: unseen},
		{
			name: "both", lowered: make([]board.Cell, 1), drift: make([]board.Drift, 2),
			want: command.ExitBlind, stderr: drift + unseen,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := clitest.Ended(t.Context(), boardVerdict(tt.lowered, tt.drift))
			if got.Code != tt.want || got.Stderr != tt.stderr {
				t.Fatalf("exit = %d, stderr %q, want %d and %q", got.Code, got.Stderr, tt.want, tt.stderr)
			}
		})
	}
}

// tearingForge runs tear at the first read of a repository's releases:
// after the board was seeded and before any cell is published.
type tearingForge struct {
	levelForge

	tear func()
}

func (f *tearingForge) ReleaseTags(ctx context.Context, owner, repo string) ([]string, error) {
	f.tear()

	return f.levelForge.ReleaseTags(ctx, owner, repo)
}

// TestTheBoardsRefusals: the five ways a board run ends before it has a
// verdict, each its exit code and its one line on stderr, with nothing
// of it on stdout.
func TestTheBoardsRefusals(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "a-file")
	writeCellFile(t, file, "")

	published := t.TempDir()
	noTrack := boardPolicy(t, `"population": {"repositories": [
	  {"repo": "widget", "tracks": [], "reason": "bears no evidence"}
	]},`)

	for _, tt := range []struct {
		name  string
		forge gh.Forge
		args  []string
		want  int
		// stderr is the whole of it.
		stderr string
	}{
		{
			name: "the policy will not load", forge: &levelForge{},
			args:   []string{"--org", "acme", "--out-dir", t.TempDir(), "--policy", "absent.json"},
			want:   command.ExitBlind,
			stderr: "level: reading the policy (--policy): open absent.json: no such file or directory\n",
		},
		{
			name: "the population cannot be enumerated", forge: &levelForge{listErr: errors.New("HTTP 502")},
			args:   []string{"--org", "acme", "--out-dir", t.TempDir()},
			want:   command.ExitBlind,
			stderr: "level: the population could not be enumerated: population: listing acme: HTTP 502\n",
		},
		{
			name: "an organisation's population holds no cell", forge: &levelForge{},
			args: []string{"--org", "acme", "--out-dir", t.TempDir()},
			want: command.ExitBlind, stderr: "level: acme's population holds no cell — a board over nobody publishes nothing\n",
		},
		{
			name: "the board cannot be pruned", forge: &levelForge{},
			args: []string{"--repo", "acme/widget", "--policy", noTrack, "--out-dir", file},
			want: command.ExitIO, stderr: "level: board: reading " + file + ": open " + file + ": not a directory\n",
		},
		{
			// The published board is there to be seeded from, and gone
			// when it is time to compare.
			name: "the boards cannot be compared",
			forge: &tearingForge{tear: func() {
				if err := os.RemoveAll(published); err != nil {
					t.Error(err)
				}

				writeCellFile(t, published, "")
			}},
			args: []string{"--repo", "acme/widget", "--out-dir", t.TempDir(), "--published", published},
			want: command.ExitIO, stderr: "level: board: reading " + published + ": open " + published + ": not a directory\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			code := levelWorld(t, tt.forge, nil).run(t.Context(), append([]string{"level"}, tt.args...), &stdout, &stderr)
			if code != tt.want || stderr.String() != tt.stderr {
				t.Fatalf("exit = %d, stderr %q, want %d and %q", code, stderr.String(), tt.want, tt.stderr)
			}

			if said := strings.TrimSuffix(tt.stderr, "\n"); strings.Contains(stdout.String(), said) {
				t.Errorf("the refusal is on stdout too:\n%s", stdout.String())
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
		lose func(e *levelEnv)
		want string
	}{
		{
			name: "no trusted root", lose: (*levelEnv).withoutTrust,
			want: "no trust material could be resolved: no root",
		},
		{
			name: "no verifier",
			lose: func(e *levelEnv) {
				e.NewBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return nil, errors.New("bad root") }
			},
			want: "the verifier could not be built: bad root",
		},
		{
			name: "a verifier that only gates",
			lose: func(e *levelEnv) {
				e.NewBundleVerifier = func([]byte) (verify.BundleVerifier, error) { return clitest.ScriptedBV{}, nil }
			},
			want: "this verifier cannot measure without an identity",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := levelWorld(t, &levelForge{}, nil)
			tt.lose(e)

			if m, err := (&levelArgs{}).measurer(t.Context(), e); err == nil || err.Error() != tt.want || m != nil {
				t.Fatalf("measurer = %v, %v, want nil and %q", m, err, tt.want)
			}
		})
	}
}

// TestTheSignersAreReadBeforeTheJudgment holds the boundary's answers,
// read while the evidence is gathered, against the same reads made when
// the judge asks: one report, whatever the subjects' certificates say.
// asked and read count the forge's file reads each way.
func TestTheSignersAreReadBeforeTheJudgment(t *testing.T) {
	t.Parallel()

	const (
		at     = "https://github.com/acme/signer/.github/workflows/"
		digest = "1111111111111111111111111111111111111111"
	)

	files := map[string][]byte{
		".github/workflows/clean.yml":  []byte("jobs:\n  s:\n    steps:\n      - run: sign\n"),
		".github/workflows/tenant.yml": []byte("jobs:\n  s:\n    steps:\n      - run: echo ${{ inputs.x }}\n"),
	}

	ranBy := func(workflow string) signingWorkflow {
		return signingWorkflow{uri: at + workflow + "@refs/heads/main", digest: digest}
	}

	var (
		clean     = ranBy("clean.yml")
		tenant    = ranBy("tenant.yml")
		gone      = ranBy("gone.yml")
		malformed = signingWorkflow{uri: "https://github.com/acme@refs/heads/main", digest: digest}
		noURI     = signingWorkflow{digest: digest}
		noDigest  = signingWorkflow{uri: clean.uri}
	)

	const unlocated = "UNDETERMINED: the certificate for widget-0 does not name the workflow that held the signing" +
		" capability, so the boundary cannot be located"

	for _, tt := range []struct {
		name    string
		signers []signingWorkflow
		// unseen adds a surface the run could not reach, which the judge
		// refuses on before it asks anything.
		unseen      bool
		asked, read int
		// reason is the requirement's own, where the row is about it.
		reason string
	}{
		{name: "a clean signer", signers: []signingWorkflow{clean}, asked: 1, read: 1},
		{name: "a signer running caller code", signers: []signingWorkflow{tenant}, asked: 1, read: 1},
		{name: "a signer that cannot be read", signers: []signingWorkflow{gone}, asked: 1, read: 1},
		// The judge refuses these two itself and asks about neither.
		{name: "a certificate with no signer", signers: []signingWorkflow{noURI}, reason: unlocated},
		{name: "a certificate with no commit", signers: []signingWorkflow{noDigest}, reason: unlocated},
		{
			name: "a signer that names no workflow", signers: []signingWorkflow{malformed},
			reason: "UNDETERMINED: the signing workflow github.com/acme@refs/heads/main at 111111111111 could not" +
				" be read: the signing identity \\\"https://github.com/acme@refs/heads/main\\\" does not name a workflow",
		},
		{name: "two signers", signers: []signingWorkflow{clean, gone}, asked: 2, read: 2},
		// Fewer reads than before: one signer, however many artifacts.
		{name: "three artifacts of one signer", signers: []signingWorkflow{clean, clean, clean}, asked: 3, read: 1},
		// Reads that did not happen before: the judge stops at its first
		// answer, and the signers after it are read all the same.
		{name: "a signer after a tenant's", signers: []signingWorkflow{tenant, clean}, asked: 1, read: 2},
		{name: "a signer after one that cannot be read", signers: []signingWorkflow{gone, clean}, asked: 1, read: 2},
		{
			name: "a signer after a certificate with none", signers: []signingWorkflow{noURI, clean},
			read: 1, reason: unlocated,
		},
		{
			name: "a signer after a certificate with no commit", signers: []signingWorkflow{noDigest, clean},
			read: 1, reason: unlocated,
		},
		{name: "a signer after two artifacts of another", signers: []signingWorkflow{clean, clean, gone}, asked: 3, read: 2},
		{name: "a surface that was not seen", signers: []signingWorkflow{clean}, unseen: true, read: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ev := &level.Evidence{Owner: "acme", Repo: "widget"}
			if tt.unseen {
				ev.PublishSurfaces = []level.PublishSurface{{Name: "release", Missing: []string{"not seen"}}}
			}

			for i, signer := range tt.signers {
				s := level.Subject{Name: fmt.Sprintf("widget-%d", i), Verified: true}
				s.Cert.BuildSignerURI, s.Cert.BuildSignerDigest = signer.uri, signer.digest
				ev.Subjects = append(ev.Subjects, s)
			}

			judge := func() string {
				var doc bytes.Buffer
				if err := level.Assess(level.TrackBuild, ev).Report().Encode(&doc); err != nil {
					t.Fatal(err)
				}

				return doc.String()
			}

			asking := &fileForge{files: files}
			ev.SignerRunsTenantCode = func(uri, digest string) (bool, error) {
				return signingWorkflow{uri: uri, digest: digest}.runsTenantCode(t.Context(), asking)
			}
			want := judge()

			reading := &fileForge{files: files}
			ev.SignerRunsTenantCode = capabilityBoundary(t.Context(), reading, ev.Subjects)
			before := reading.reads

			if got := judge(); got != want {
				t.Errorf("the report changed:\n%s\nwant:\n%s", got, want)
			}

			if !strings.Contains(want, `"build/unforgeable","value":"`+tt.reason) {
				t.Errorf("the report does not carry the reason %q:\n%s", tt.reason, want)
			}

			if reading.reads != before {
				t.Errorf("the judge made %d read(s) of its own", reading.reads-before)
			}

			if asking.reads != tt.asked || reading.reads != tt.read {
				t.Errorf("%d read(s) when asked and %d ahead, want %d and %d",
					asking.reads, reading.reads, tt.asked, tt.read)
			}
		})
	}
}

// TestASignerNoSubjectCarriedIsNotCleared: a question about a workflow
// this run never read has no answer, which is not a clear boundary.
func TestASignerNoSubjectCarriedIsNotCleared(t *testing.T) {
	t.Parallel()

	boundary := capabilityBoundary(t.Context(), &fileForge{}, nil)

	tenant, err := boundary("https://github.com/acme/signer/sign.yml", "1")
	if tenant || err == nil || err.Error() != "no artifact's certificate names it, so it was never read" {
		t.Errorf("a workflow this run never read answered %v, %v", tenant, err)
	}
}
