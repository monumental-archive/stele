// Internal tests for the emit verb's dispatch: the environment is
// scripted, so every guard and exit path is a table row. The engine itself is proven in internal/emit; the render in
// internal/verify.

package emitcmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/chain/chaintest"
	"github.com/monumental-archive/stele/internal/cli/clitest"
	"github.com/monumental-archive/stele/internal/cli/command"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/gittest"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/standin"
)

const emitRev = "1111111111111111111111111111111111111111"

// fakeEmitGit is a one-commit history with no notes — the genesis
// case, the shortest full path through the engine.
type fakeEmitGit struct {
	notes map[string][]byte
}

// HistoryAt is the history as it stands: a run takes it before it
// writes.
func (g *fakeEmitGit) HistoryAt(context.Context, *policy.ProtectedBranch, string) (*chain.History, error) {
	return chaintest.Line(g.notes, emitRev)
}

func (g *fakeEmitGit) CommitterIdent(context.Context) error { return nil }

func (g *fakeEmitGit) DryRunPushNotes(context.Context, string) error     { return nil }
func (g *fakeEmitGit) Parents(context.Context, string) ([]string, error) { return nil, nil }
func (g *fakeEmitGit) CommitTime(context.Context, string) (string, error) {
	return "2026-08-01T00:00:00Z", nil
}

func (g *fakeEmitGit) IsAncestor(context.Context, string, string) (bool, error) {
	return true, nil
}

func (g *fakeEmitGit) Note(_ context.Context, rev string) ([]byte, error) {
	return g.notes[rev], nil
}

func (g *fakeEmitGit) AddNote(_ context.Context, rev string, note []byte) error {
	g.notes[rev] = append(bytes.TrimRight(note, "\n"), '\n')

	return nil
}

// StageNotes stages nothing: what is written is written in place.
func (g *fakeEmitGit) StageNotes(context.Context) (func(context.Context) error, error) {
	return func(context.Context) error { return nil }, nil
}

func (g *fakeEmitGit) FetchNotes(context.Context) error { return nil }
func (g *fakeEmitGit) PushNotes(context.Context) error  { return nil }

// fakeEmitSigner mirrors the emit package's test signer: a bundle the
// scripted verifier accepts unconditionally.
type fakeEmitSigner struct{}

func (fakeEmitSigner) Sign(context.Context, []byte) ([]byte, error) {
	return []byte(`{"scripted": "bundle"}`), nil
}

func (fakeEmitSigner) Check(context.Context) error { return nil }

// emitsChain scripts what a chain emission is handed: its repository,
// or why that cannot be opened, its signer and its clock.
func (e *emitEnv) emitsChain(t *testing.T, g chainGit, gitErr error) {
	t.Helper()

	// The scripted world's reserved identity, since an absent ref is a
	// refusal in its own right (stele#69 item 4).
	e.finds(map[string]string{"GITHUB_WORKFLOW_REF": splitWorkflowRef})

	e.emitsInto(g, gitErr)
	e.signs(fakeEmitSigner{})
	e.stamps(time.Date(2026, 8, 15, 12, 0, 0, 0, time.UTC))
}

// chainFiles is the shared fixture files, and the claims payload the
// chain mode reads beside them.
type chainFiles struct {
	clitest.Inputs

	claims string
}

// emitFiles adds the chain mode's claims payload to the shared
// fixture files.
func emitFiles(t *testing.T) chainFiles {
	t.Helper()

	px := clitest.NewInputs(t)
	claims := filepath.Join(t.TempDir(), "claims.json")

	const doc = `{
	  "rulesReadAt": "2026-08-15T00:00:00Z",
	  "rulesetsUpdatedAt": [1000000],
	  "controls": [{"property": "ORG_SOURCE_GATED", "evidence": [{"rule": "live"}]}]
	}`

	if err := os.WriteFile(claims, []byte(doc), command.OwnerRW); err != nil {
		t.Fatal(err)
	}

	return chainFiles{Inputs: px, claims: claims}
}

func chainArgs(px chainFiles) []string {
	return []string{
		"emit", "chain",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--git-dir", "ignored-by-the-seam", "--committer", splitCommitter,
		"--rev", emitRev, "--claims", px.claims,
		"--actor", "octocat", "--actor-id", "583231",
		"--machinery-digest", strings.Repeat("b", 40),
		"--policy-uri", "https://github.com/acme/canon/blob/x/slsa/policy.json",
		"--genesis",
	}
}

func TestEmitChainPasses(t *testing.T) {
	e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})

	g := &fakeEmitGit{notes: map[string][]byte{}}
	e.emitsChain(t, g, nil)

	px := emitFiles(t)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), chainArgs(px), &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d, stderr: %s", code, stderr.String())
	}

	if g.notes[emitRev] == nil {
		t.Error("no note was written for the pushed revision")
	}

	if !strings.Contains(stdout.String(), "pushed") {
		t.Errorf("stdout = %q, want the push line", stdout.String())
	}
}

func TestEmitChainRefusalExitsOne(t *testing.T) {
	e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})

	g := &fakeEmitGit{notes: map[string][]byte{}}
	e.emitsChain(t, g, nil)

	px := emitFiles(t)

	// Not genesis, and no genesis link on the history: the engine
	// refuses and the process reports it as a verification failure.
	args := chainArgs(px)
	args = args[:len(args)-1] // drop --genesis

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), args, &stdout, &stderr)
	if code != command.ExitRefused || !strings.Contains(stderr.String(), "no genesis link") {
		t.Fatalf("Run = %d, stderr %q — want the engine refusal", code, stderr.String())
	}
}

func TestEmitChainGitOpenFailure(t *testing.T) {
	e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
	e.emitsChain(t, nil, errors.New("not a repository"))

	px := emitFiles(t)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), chainArgs(px), &stdout, &stderr)
	if code != command.ExitRefused || !strings.Contains(stderr.String(), "not a repository") {
		t.Fatalf("Run = %d, stderr %q — want the open failure", code, stderr.String())
	}
}

func TestEmitVSARefusalExitsOne(t *testing.T) {
	e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{Err: errors.New("store torn")})
	e.tagsRelease()

	px := clitest.NewInputs(t)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"emit", "vsa",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget", "--tag", "v1.2.3", "--git-dir", "the-seam-names-it",
		"--subjects", px.Subjects, "--sboms", px.Subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
		"--policy-uri", "https://github.com/acme/canon/blob/x/slsa/policy.json",
	}, &stdout, &stderr)

	if code != command.ExitRefused || !strings.Contains(stderr.String(), "store torn") {
		t.Fatalf("Run = %d, stderr %q — want the store refusal", code, stderr.String())
	}
}

func TestEmitUsageRefusals(t *testing.T) {
	e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})

	px := clitest.NewInputs(t)

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no mode", []string{"emit"}, "a mode is required"},
		{"unknown mode", []string{"emit", "conjure"}, "unknown mode"},
		{"bad flag", []string{"emit", "chain", "--conjure"}, ""},
		{
			"repo not owner/repo",
			[]string{"emit", "chain", "--policy", px.Policy, "--trusted-root", px.Root, "--repo", "solo"},
			"owner/repo",
		},
		{
			"repo with no owner",
			[]string{"emit", "chain", "--policy", px.Policy, "--trusted-root", px.Root, "--repo", "/widget"},
			"--repo must be owner/repo",
		},
		{
			"no repo",
			[]string{"emit", "chain", "--policy", px.Policy, "--trusted-root", px.Root},
			"--repo must be owner/repo",
		},
		{
			"policy missing",
			[]string{"emit", "chain", "--repo", "acme/widget", "--trusted-root", px.Root},
			"--policy is required",
		},
		{
			"two roots named at once",
			[]string{
				"emit", "chain", "--repo", "acme/widget", "--policy", px.Policy,
				"--trusted-root", px.Root, "--tuf-root", "/a.json", "--tuf-mirror", "https://tuf.acme.example",
			},
			"one root, named once",
		},
		{
			"git dir missing",
			[]string{"emit", "chain", "--repo", "acme/widget", "--policy", px.Policy, "--trusted-root", px.Root},
			"--git-dir is required",
		},
		{
			// The scratch location under --clone is engine-owned; a
			// caller-named path is the restated preparation the flag
			// exists to remove, refused rather than ignored.
			"git-dir alongside clone",
			[]string{
				"emit", "chain", "--repo", "acme/widget",
				"--policy", px.Policy, "--trusted-root", px.Root,
				"--git-dir", "x", "--clone", "https://example.test/acme/widget.git",
			},
			"--git-dir cannot accompany --clone — the engine materializes its own scratch repository, and a " +
				"caller-named path is the restated preparation --clone exists to remove",
		},
		{
			"claims missing",
			[]string{
				"emit", "chain", "--repo", "acme/widget",
				"--policy", px.Policy, "--trusted-root", px.Root, "--git-dir", "x", "--committer", splitCommitter,
			},
			"--claims is required",
		},
		{
			"claims unreadable",
			[]string{
				"emit", "chain", "--repo", "acme/widget",
				"--policy", px.Policy, "--trusted-root", px.Root, "--git-dir", "x", "--committer", splitCommitter,
				"--claims", "/nonexistent",
			},
			"nonexistent",
		},
		{
			"claims malformed",
			[]string{
				"emit", "chain", "--repo", "acme/widget",
				"--policy", px.Policy, "--trusted-root", px.Root, "--git-dir", "x", "--committer", splitCommitter,
				"--claims", px.Policy,
			},
			"claims payload",
		},
		{
			"subjects missing",
			[]string{"emit", "vsa", "--repo", "acme/widget", "--policy", px.Policy, "--trusted-root", px.Root},
			"--subjects is required",
		},
		{
			"sboms missing",
			[]string{
				"emit", "vsa", "--repo", "acme/widget",
				"--policy", px.Policy, "--trusted-root", px.Root, "--subjects", px.Subjects,
			},
			"--sboms is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			if code := e.run(t.Context(), tt.args, &stdout, &stderr); code != command.ExitUsage {
				t.Fatalf("Run = %d, want %d (stderr: %s)", code, command.ExitUsage, stderr.String())
			}

			if !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("stderr = %q, want it to name %q", stderr.String(), tt.want)
			}
		})
	}
}

func TestEmitOutputFailures(t *testing.T) {
	e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})

	g := &fakeEmitGit{notes: map[string][]byte{}}
	e.emitsChain(t, g, nil)

	px := emitFiles(t)

	t.Run("dead stdout during a passing run", func(t *testing.T) {
		var stderr bytes.Buffer

		if code := e.run(t.Context(), chainArgs(px), clitest.FailWriter{}, &stderr); code != command.ExitIO {
			t.Fatalf("Run = %d, want %d", code, command.ExitIO)
		}
	})

	t.Run("dead stderr on a usage error", func(t *testing.T) {
		if code := e.run(t.Context(), []string{"emit"}, clitest.FailWriter{}, clitest.FailWriter{}); code != command.ExitIO {
			t.Fatalf("Run = %d, want %d", code, command.ExitIO)
		}

		if code := e.run(
			t.Context(), []string{"emit", "conjure"}, clitest.FailWriter{}, clitest.FailWriter{},
		); code != command.ExitIO {
			t.Fatalf("Run = %d, want %d", code, command.ExitIO)
		}
	})
}

// TestCosignSigner proves the signer against a stand-in cosign on
// PATH (internal/standin — never a written script, stele#320): what it
// is asked, the success path (bundle read back) and the failure path
// (non-zero exit surfaces cosign's own words).
func TestCosignSigner(t *testing.T) {
	dir := standin.Plant(t, "cosign", &standin.Spec{WriteAfter: "--bundle", Write: `{"stub":"bundle"}`})
	t.Setenv("PATH", dir)

	s := cosignSigner{dir: t.TempDir()}

	bundle, err := s.Sign(t.Context(), []byte(`{"the":"payload"}`))
	if err != nil {
		t.Fatalf("Sign = %v", err)
	}

	if string(bundle) != `{"stub":"bundle"}` {
		t.Errorf("Sign returned %q, want the bundle the tool wrote", bundle)
	}

	payload := filepath.Join(s.dir, "payload.json")
	want := []string{"sign-blob", "--yes", "--bundle", filepath.Join(s.dir, "bundle.json"), payload}

	if got := standin.Argv(t, dir); !slices.Equal(got, want) {
		t.Errorf("cosign was asked %q, want %q", got, want)
	}

	if got := clitest.MustRead(t, payload); got != `{"the":"payload"}` {
		t.Errorf("cosign was handed %q, want the payload", got)
	}
}

// TestCosignSignerFailures: a cosign that fails is reported by what was
// asked of it and in its own words.
func TestCosignSignerFailures(t *testing.T) {
	dir := standin.Plant(t, "cosign", &standin.Spec{Stderr: "no ambient identity\n", Exit: 1})
	t.Setenv("PATH", dir)

	s := cosignSigner{dir: t.TempDir()}

	const signing = "cosign sign-blob: exit status 1: no ambient identity"
	if _, err := s.Sign(t.Context(), []byte(`{}`)); err == nil || err.Error() != signing {
		t.Errorf("Sign = %v, want %q", err, signing)
	}

	const checking = "cosign is not usable on PATH: exit status 1: no ambient identity"
	if err := s.Check(t.Context()); err == nil || err.Error() != checking {
		t.Errorf("Check = %v, want %q", err, checking)
	}

	calls := standin.Calls(t, dir)
	if last := calls[len(calls)-1].Args; !slices.Equal(last, []string{"version"}) {
		t.Errorf("the check asked cosign %q, want its version", last)
	}
}

// TestEmitGitWrapper proves the remote's currying over a real repository:
// fetch and push reach the named remote.
func TestEmitGitWrapper(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	splitGit(t, dir, "init", "-q", "-b", "main")
	splitGit(t, dir, "commit", "-q", "--allow-empty", "-m", "one")
	splitGit(t, dir, "notes", "add", "-m", "n", "HEAD")

	remote := t.TempDir()
	splitGit(t, remote, "init", "-q", "--bare")
	splitGit(t, dir, "remote", "add", "origin", remote)

	g, err := openEmitGit(t.Context(), dir, "refs/notes/commits", "origin", "", splitAuthor())
	if err != nil {
		t.Fatalf("openEmitGit = %v", err)
	}

	if err := g.PushNotes(t.Context()); err != nil {
		t.Errorf("PushNotes = %v", err)
	}

	if err := g.FetchNotes(t.Context()); err != nil {
		t.Errorf("FetchNotes = %v", err)
	}

	if _, err := openEmitGit(t.Context(), t.TempDir(), "refs/notes/commits", "origin", "", splitAuthor()); err == nil {
		t.Error("openEmitGit accepted a directory git does not recognise")
	}

	const want = `gitrepo: notes ref "commits" is not fully qualified`
	if _, err := openEmitGit(t.Context(), dir, "commits", "origin", "", splitAuthor()); err == nil || err.Error() != want {
		t.Errorf("openEmitGit = %v, want %q", err, want)
	}
}

// TestEmitGitStagesItsLedger: a note written while the ledger is staged
// is read back from the scratch copy and is not in the ledger once the
// staging is released. A repository that is gone stages nothing.
func TestEmitGitStagesItsLedger(t *testing.T) {
	t.Parallel()

	repo := gittest.New(t)
	rev := repo.Commit("one")

	g, err := openEmitGit(t.Context(), repo.Dir, splitNotesRef, "origin", "", splitAuthor())
	if err != nil {
		t.Fatal(err)
	}

	release, err := g.StageNotes(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if err := g.AddNote(t.Context(), rev, []byte("staged\n")); err != nil {
		t.Fatal(err)
	}

	if note, err := g.Note(t.Context(), rev); err != nil || string(note) != "staged\n" {
		t.Errorf("Note while staged = %q, %v, want what was written", note, err)
	}

	if err := release(t.Context()); err != nil {
		t.Fatal(err)
	}

	if note, err := g.Note(t.Context(), rev); err != nil || note != nil {
		t.Errorf("Note once released = %q, %v, want none in the ledger", note, err)
	}

	if err := g.AddNote(t.Context(), rev, []byte("kept\n")); err != nil {
		t.Fatal(err)
	}

	if note := repo.Git("notes", "--ref", splitNotesRef, "show", rev); note != "kept" {
		t.Errorf("the ledger's note = %q, want the one written once released", note)
	}

	if err := os.RemoveAll(repo.Dir); err != nil {
		t.Fatal(err)
	}

	if _, err := g.StageNotes(t.Context()); err == nil {
		t.Error("StageNotes staged the ledger of a repository that is gone")
	}
}

func TestEmitVSAManifestRefusals(t *testing.T) {
	e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})

	px := clitest.NewInputs(t)
	bad := filepath.Join(t.TempDir(), "bad.sha256")

	if err := os.WriteFile(bad, []byte("not a manifest line\n"), command.OwnerRW); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name            string
		subjects, sboms string
		want            string
	}{
		{"subjects unreadable", "/nonexistent", px.Subjects, "nonexistent"},
		{"subjects malformed", bad, px.Subjects, "not a sha256sum record"},
		{"sboms unreadable", px.Subjects, "/nonexistent", "nonexistent"},
		{"sboms malformed", px.Subjects, bad, "not a sha256sum record"},
	}

	t.Run("plan malformed", func(t *testing.T) {
		got := e.ran(t, []string{
			"emit", "vsa",
			"--policy", px.Policy, "--trusted-root", px.Root, "--repo", "acme/widget", "--tag", "v1.2.3",
			"--subjects", px.Subjects, "--sboms", px.Subjects, "--inventories", bad,
			"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
		})
		if got.Code != command.ExitUsage || !strings.Contains(got.Stderr, "not a sha256sum record") {
			t.Fatalf("%+v, want the plan refused", got)
		}
	})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			code := e.run(t.Context(), []string{
				"emit", "vsa",
				"--policy", px.Policy, "--trusted-root", px.Root,
				"--repo", "acme/widget", "--tag", "v1.2.3",
				"--subjects", tt.subjects, "--sboms", tt.sboms,
				"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
			}, &stdout, &stderr)

			if code != command.ExitUsage || !strings.Contains(stderr.String(), tt.want) {
				t.Fatalf("Run = %d, stderr %q — want %q", code, stderr.String(), tt.want)
			}
		})
	}
}

// TestEmitGitPreflightAdapters drives the two preflight adapters over
// a real repository that names no identity: the probe is asked about the
// author the run was given, and a repo with no notes ref refuses the
// push proof.
func TestEmitGitPreflightAdapters(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	for _, args := range [][]string{
		{"init", "-q"},
		{"config", "user.useConfigOnly", "true"},
		{"-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "seed"},
	} {
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = gitrepo.Env()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}

	g, err := openEmitGit(t.Context(), dir, "refs/notes/commits", "origin", "", splitAuthor())
	if err != nil {
		t.Fatalf("openEmitGit = %v", err)
	}

	if err := g.CommitterIdent(t.Context()); err != nil {
		t.Errorf("CommitterIdent = %v, want the author given accepted", err)
	}

	if err := g.DryRunPushNotes(t.Context(), "0000000000000000000000000000000000000000"); err == nil {
		t.Fatal("a repository with no notes ref proved a push")
	}
}

// policyNamingNotesRef is a policy whose one protected branch, main,
// names its ledger — the value --clone must derive its fetch refspec
// from.
func policyNamingNotesRef(ref string) *policy.Policy {
	name := "main"

	return &policy.Policy{Source: &policy.Source{
		ProtectedBranches: []policy.ProtectedBranch{{Name: &name, NotesRef: &ref}},
	}}
}

// --clone: the refs a scratch tree needs come from the POLICY that
// names them, not from a refspec the caller restates.
//
// That coupling is the whole reason the preparation moved in. A
// caller hardcoding `refs/notes/commits` while the policy names
// something else leaves the emitter looking for a ledger nobody
// fetched — and founding a new chain instead of extending one, which
// is the failure this makes unspellable.
func TestEmitClonePreparesTheRefsThePolicyNames(t *testing.T) {
	var got struct {
		dir, notesRef, remote, token, branch string
		author                               gitrepo.Author
		called                               bool
	}

	e := newEmitTestEnv(t)
	e.cloneEmitGit = func(
		_ context.Context, dir, notesRef, remote, token, branch string, author gitrepo.Author,
	) (chainGit, error) {
		got.dir, got.notesRef, got.remote = dir, notesRef, remote
		got.token, got.branch, got.author = token, branch, author
		got.called = true

		return nil, errors.New("stop here: the wiring is what this row proves")
	}

	e.finds(map[string]string{"GITHUB_TOKEN": "tok"})

	ea := &emitArgs{
		clone:  "https://example.test/acme/widget.git",
		ref:    "refs/heads/main",
		author: splitAuthor(),
		p:      policyNamingNotesRef("refs/notes/ledger"),
	}

	work := t.TempDir()

	if _, err := emitRepo(t.Context(), e, ea, work); err == nil {
		t.Fatal("emitRepo = nil error, want the stub's")
	}

	if !got.called {
		t.Fatal("--clone did not prepare the tree")
	}

	if got.notesRef != "refs/notes/ledger" {
		t.Errorf("fetched %q, want the ref the POLICY names", got.notesRef)
	}

	if got.branch != "refs/heads/main" {
		t.Errorf("fetched branch %q, want the ref under attestation", got.branch)
	}

	// The scratch location is ENGINE-owned: inside this run's staging
	// temp, never a caller-named path (the missing-directory class).
	if got.remote != "https://example.test/acme/widget.git" || got.dir != filepath.Join(work, "scratch-repo") {
		t.Errorf("clone = %q into %q, want the engine-owned scratch under %q", got.remote, got.dir, work)
	}

	if got.token != "tok" {
		t.Errorf("token = %q, want the run's own", got.token)
	}

	if got.author != splitAuthor() {
		t.Errorf("author = %+v, want the one the run was given", got.author)
	}
}

// Without --clone nothing networks before the push: the tree must
// already exist, which keeps the no-network default a property rather
// than a habit.
func TestEmitWithoutCloneDoesNotNetwork(t *testing.T) {
	cloned := false
	e := newEmitTestEnv(t)
	e.cloneEmitGit = func(
		context.Context, string, string, string, string, string, gitrepo.Author,
	) (chainGit, error) {
		cloned = true

		return nil, errors.New("must not be called")
	}

	opened := false
	e.openEmitGit = func(context.Context, string, string, string, string, gitrepo.Author) (chainGit, error) {
		opened = true

		return nil, errors.New("stop here")
	}

	ea := &emitArgs{gitDir: "/existing", ref: "refs/heads/main", p: policyNamingNotesRef("refs/notes/commits")}
	if _, err := emitRepo(t.Context(), e, ea, t.TempDir()); err == nil {
		t.Fatal("emitRepo = nil error, want the stub's")
	}

	if cloned {
		t.Error("a run without --clone reached the network")
	}

	if !opened {
		t.Error("a run without --clone did not open the existing tree")
	}
}

func TestEmitCloneRefusals(t *testing.T) {
	tests := []struct {
		name string
		args emitArgs
		want string
	}{
		{
			name: "a clone with no branch to fetch",
			args: emitArgs{clone: "u"},
			want: `emit: policy: "" is not a protected branch — source.protectedBranches declares refs/heads/main`,
		},
		{
			name: "an existing tree and a branch nothing protects",
			args: emitArgs{gitDir: "/existing", ref: "refs/heads/next"},
			want: `emit: policy: "refs/heads/next" is not a protected branch`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ea := tt.args
			ea.p = policyNamingNotesRef("refs/notes/commits")

			_, err := emitRepo(t.Context(), newEmitTestEnv(t), &ea, t.TempDir())
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("emitRepo = %v, want it to mention %q", err, tt.want)
			}
		})
	}
}

// TestEmitChainClonesForReal runs the whole --clone leg with NO git
// scripted: the outage shipped because the scripts hid the real path
// from every test, so the real path is now a tested path —
// engine-owned scratch materialization, the bare init, the strict
// branch fetch, the ledger probe on an unfounded chain (genesis),
// the note write and the push back to the remote. Only the signer,
// the bundle verifier and the clock are scripted.
func TestEmitChainClonesForReal(t *testing.T) {
	e := scriptedEmit(t, clitest.ScriptedBV{}, clitest.ScriptedStore{})
	e.finds(map[string]string{"GITHUB_WORKFLOW_REF": splitWorkflowRef})

	e.signs(fakeEmitSigner{})
	e.stamps(time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC))

	// A bare remote seeded with one commit on main and NO ledger —
	// the fresh repository every genesis run meets.
	remoteDir := t.TempDir()
	splitGit(t, remoteDir, "init", "-q", "--bare")

	seed := gittest.New(t)
	tip := seed.Commit("one")
	seed.Git("push", "-q", remoteDir, "main")

	px := emitFiles(t)

	var stdout, stderr bytes.Buffer

	code := e.run(t.Context(), []string{
		"emit", "chain",
		"--policy", px.Policy, "--trusted-root", px.Root,
		"--repo", "acme/widget",
		"--clone", remoteDir,
		"--committer", splitCommitter,
		"--ref", "refs/heads/main",
		"--rev", tip, "--claims", px.claims,
		"--actor", "octocat", "--actor-id", "583231",
		"--machinery-digest", strings.Repeat("b", 40),
		"--policy-uri", "https://github.com/acme/canon/blob/x/slsa/policy.json",
		"--genesis",
	}, &stdout, &stderr)
	if code != command.ExitOK {
		t.Fatalf("Run = %d, stderr: %s", code, stderr.String())
	}

	// The push landed: the REMOTE now carries the founded ledger,
	// with a note on the attested revision.
	if ref := splitGit(t, remoteDir, "rev-parse", "--verify", "refs/notes/commits"); ref == "" {
		t.Fatal("the remote has no ledger after a genesis emit")
	}

	if listing := splitGit(t, remoteDir, "notes", "--ref", "refs/notes/commits", "list", tip); listing == "" {
		t.Errorf("no note on the attested revision %s", tip)
	}
}
