// Internal tests for the emit verb's dispatch: the environment is
// scripted, so every guard and exit path is a table row. The engine itself is proven in internal/emit; the render in
// internal/verify.

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/chain"
	"github.com/monumental-archive/stele/internal/chain/chaintest"
	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/gitrepo"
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
func (e *env) emitsChain(t *testing.T, g emit.Git, gitErr error) {
	t.Helper()

	// CI itself runs under a workflow ref; the guard under test must
	// see the caller's scripted world, not the harness's own identity.
	// The scripted world's reserved identity, since an absent ref is
	// now a refusal in its own right (stele#69 item 4).
	t.Setenv("GITHUB_WORKFLOW_REF", "acme/widget/.github/workflows/source-attest.yml@refs/heads/main")

	e.emitsInto(g, gitErr)
	e.signs(fakeEmitSigner{})
	e.stamps(time.Date(2026, 8, 15, 12, 0, 0, 0, time.UTC))
}

// chainFiles is the shared fixture files, and the claims payload the
// chain mode reads beside them.
type chainFiles struct {
	paths

	claims string
}

// emitFiles adds the chain mode's claims payload to the shared
// fixture files.
func emitFiles(t *testing.T) chainFiles {
	t.Helper()

	px := files(t)
	claims := filepath.Join(t.TempDir(), "claims.json")

	const doc = `{
	  "rulesReadAt": "2026-08-15T00:00:00Z",
	  "rulesetsUpdatedAt": [1000000],
	  "controls": [{"property": "ORG_SOURCE_GATED", "evidence": [{"rule": "live"}]}]
	}`

	if err := os.WriteFile(claims, []byte(doc), ownerRW); err != nil {
		t.Fatal(err)
	}

	return chainFiles{paths: px, claims: claims}
}

func chainArgs(px chainFiles) []string {
	return []string{
		"emit", "chain",
		"--policy", px.policy, "--trusted-root", px.root,
		"--repo", "acme/widget", "--git-dir", "ignored-by-the-seam",
		"--rev", emitRev, "--claims", px.claims,
		"--actor", "octocat", "--actor-id", "583231",
		"--machinery-digest", strings.Repeat("b", 40),
		"--policy-uri", "https://github.com/acme/canon/blob/x/slsa/policy.json",
		"--genesis",
	}
}

func TestEmitChainPasses(t *testing.T) {
	e := scriptedEnv(t, scriptedBV{}, scriptedStore{})

	g := &fakeEmitGit{notes: map[string][]byte{}}
	e.emitsChain(t, g, nil)

	px := emitFiles(t)

	var stdout, stderr bytes.Buffer

	code := runIn(t, e, chainArgs(px), &stdout, &stderr)
	if code != exitOK {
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
	e := scriptedEnv(t, scriptedBV{}, scriptedStore{})

	g := &fakeEmitGit{notes: map[string][]byte{}}
	e.emitsChain(t, g, nil)

	px := emitFiles(t)

	// Not genesis, and no genesis link on the history: the engine
	// refuses and the process reports it as a verification failure.
	args := chainArgs(px)
	args = args[:len(args)-1] // drop --genesis

	var stdout, stderr bytes.Buffer

	code := runIn(t, e, args, &stdout, &stderr)
	if code != exitRefused || !strings.Contains(stderr.String(), "no genesis link") {
		t.Fatalf("Run = %d, stderr %q — want the engine refusal", code, stderr.String())
	}
}

func TestEmitChainGitOpenFailure(t *testing.T) {
	e := scriptedEnv(t, scriptedBV{}, scriptedStore{})
	e.emitsChain(t, nil, errors.New("not a repository"))

	px := emitFiles(t)

	var stdout, stderr bytes.Buffer

	code := runIn(t, e, chainArgs(px), &stdout, &stderr)
	if code != exitRefused || !strings.Contains(stderr.String(), "not a repository") {
		t.Fatalf("Run = %d, stderr %q — want the open failure", code, stderr.String())
	}
}

func TestEmitVSARefusalExitsOne(t *testing.T) {
	e := scriptedEnv(t, scriptedBV{}, scriptedStore{err: errors.New("store torn")})

	px := files(t)

	var stdout, stderr bytes.Buffer

	code := runIn(t, e, []string{
		"emit", "vsa",
		"--policy", px.policy, "--trusted-root", px.root,
		"--repo", "acme/widget", "--tag", "v1.2.3",
		"--subjects", px.subjects, "--sboms", px.subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
		"--policy-uri", "https://github.com/acme/canon/blob/x/slsa/policy.json",
	}, &stdout, &stderr)

	if code != exitRefused || !strings.Contains(stderr.String(), "store torn") {
		t.Fatalf("Run = %d, stderr %q — want the store refusal", code, stderr.String())
	}
}

func TestEmitUsageRefusals(t *testing.T) {
	e := scriptedEnv(t, scriptedBV{}, scriptedStore{})

	px := files(t)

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
			[]string{"emit", "chain", "--policy", px.policy, "--trusted-root", px.root, "--repo", "solo"},
			"owner/repo",
		},
		{
			"policy missing",
			[]string{"emit", "chain", "--repo", "acme/widget", "--trusted-root", px.root},
			"--policy is required",
		},
		{
			"two roots named at once",
			[]string{
				"emit", "chain", "--repo", "acme/widget", "--policy", px.policy,
				"--trusted-root", px.root, "--tuf-root", "/a.json", "--tuf-mirror", "https://tuf.acme.example",
			},
			"one root, named once",
		},
		{
			"git dir missing",
			[]string{"emit", "chain", "--repo", "acme/widget", "--policy", px.policy, "--trusted-root", px.root},
			"--git-dir is required",
		},
		{
			// The scratch location under --clone is engine-owned; a
			// caller-named path is the restated preparation the flag
			// exists to remove, refused rather than ignored.
			"git-dir alongside clone",
			[]string{
				"emit", "chain", "--repo", "acme/widget",
				"--policy", px.policy, "--trusted-root", px.root,
				"--git-dir", "x", "--clone", "https://example.test/acme/widget.git",
			},
			"--git-dir cannot accompany --clone",
		},
		{
			"claims missing",
			[]string{
				"emit", "chain", "--repo", "acme/widget",
				"--policy", px.policy, "--trusted-root", px.root, "--git-dir", "x",
			},
			"--claims is required",
		},
		{
			"claims unreadable",
			[]string{
				"emit", "chain", "--repo", "acme/widget",
				"--policy", px.policy, "--trusted-root", px.root, "--git-dir", "x",
				"--claims", "/nonexistent",
			},
			"nonexistent",
		},
		{
			"claims malformed",
			[]string{
				"emit", "chain", "--repo", "acme/widget",
				"--policy", px.policy, "--trusted-root", px.root, "--git-dir", "x",
				"--claims", px.policy,
			},
			"claims payload",
		},
		{
			"subjects missing",
			[]string{"emit", "vsa", "--repo", "acme/widget", "--policy", px.policy, "--trusted-root", px.root},
			"--subjects is required",
		},
		{
			"sboms missing",
			[]string{
				"emit", "vsa", "--repo", "acme/widget",
				"--policy", px.policy, "--trusted-root", px.root, "--subjects", px.subjects,
			},
			"--sboms is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			if code := runIn(t, e, tt.args, &stdout, &stderr); code != exitUsage {
				t.Fatalf("Run = %d, want %d (stderr: %s)", code, exitUsage, stderr.String())
			}

			if !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("stderr = %q, want it to name %q", stderr.String(), tt.want)
			}
		})
	}
}

func TestEmitOutputFailures(t *testing.T) {
	e := scriptedEnv(t, scriptedBV{}, scriptedStore{})

	g := &fakeEmitGit{notes: map[string][]byte{}}
	e.emitsChain(t, g, nil)

	px := emitFiles(t)

	t.Run("dead stdout during a passing run", func(t *testing.T) {
		var stderr bytes.Buffer

		if code := runIn(t, e, chainArgs(px), failWriterI{}, &stderr); code != exitIO {
			t.Fatalf("Run = %d, want %d", code, exitIO)
		}
	})

	t.Run("dead stderr on a usage error", func(t *testing.T) {
		if code := runIn(t, e, []string{"emit"}, failWriterI{}, failWriterI{}); code != exitIO {
			t.Fatalf("Run = %d, want %d", code, exitIO)
		}

		if code := runIn(t, e, []string{"emit", "conjure"}, failWriterI{}, failWriterI{}); code != exitIO {
			t.Fatalf("Run = %d, want %d", code, exitIO)
		}
	})
}

// TestCosignSigner proves the signer against a stand-in cosign on
// PATH (internal/standin — never a written script, stele#320): the
// success path (bundle read back) and the failure path (non-zero exit
// surfaces cosign's own words).
func TestCosignSigner(t *testing.T) {
	dir := standin.Plant(t, "cosign", &standin.Spec{WriteAfter: "--bundle", Write: `{"stub":"bundle"}`})
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	s := cosignSigner{dir: t.TempDir()}

	bundle, err := s.Sign(t.Context(), []byte(`{"the":"payload"}`))
	if err != nil {
		t.Fatalf("Sign = %v", err)
	}

	if string(bundle) != `{"stub":"bundle"}` {
		t.Errorf("Sign returned %q, want the bundle the tool wrote", bundle)
	}

	failing := standin.Plant(t, "cosign", &standin.Spec{Stderr: "no ambient identity\n", Exit: 1})
	t.Setenv("PATH", failing+string(os.PathListSeparator)+os.Getenv("PATH"))

	if _, err := s.Sign(t.Context(), []byte(`{}`)); err == nil || !strings.Contains(err.Error(), "no ambient identity") {
		t.Errorf("Sign = %v, want cosign's own failure words", err)
	}
}

// TestEmitGitWrapper proves the remote's currying over a real repository:
// fetch and push reach the named remote.
func TestEmitGitWrapper(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	run := func(args ...string) {
		t.Helper()

		//nolint:gosec // test-owned args
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = gitrepo.Env(
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@e", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@e",
		)

		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}

	run("init", "-q", "-b", "main")
	run("commit", "-q", "--allow-empty", "-m", "one")
	run("notes", "add", "-m", "n", "HEAD")

	remote := t.TempDir()
	run2 := exec.CommandContext(t.Context(), "git", "-C", remote, "init", "-q", "--bare") //nolint:gosec // test-owned args
	run2.Env = gitrepo.Env()
	if out, err := run2.CombinedOutput(); err != nil {
		t.Fatalf("git init --bare: %v: %s", err, out)
	}

	run("remote", "add", "origin", remote)

	g, err := openEmitGit(t.Context(), dir, "refs/notes/commits", "origin", "")
	if err != nil {
		t.Fatalf("openEmitGit = %v", err)
	}

	if err := g.PushNotes(t.Context()); err != nil {
		t.Errorf("PushNotes = %v", err)
	}

	if err := g.FetchNotes(t.Context()); err != nil {
		t.Errorf("FetchNotes = %v", err)
	}

	if _, err := openEmitGit(t.Context(), t.TempDir(), "refs/notes/commits", "origin", ""); err == nil {
		t.Error("openEmitGit accepted a directory git does not recognise")
	}
}

func TestEmitVSAManifestRefusals(t *testing.T) {
	e := scriptedEnv(t, scriptedBV{}, scriptedStore{})

	px := files(t)
	bad := filepath.Join(t.TempDir(), "bad.sha256")

	if err := os.WriteFile(bad, []byte("not a manifest line\n"), ownerRW); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name            string
		subjects, sboms string
		want            string
	}{
		{"subjects unreadable", "/nonexistent", px.subjects, "nonexistent"},
		{"subjects malformed", bad, px.subjects, "not a sha256sum record"},
		{"sboms unreadable", px.subjects, "/nonexistent", "nonexistent"},
		{"sboms malformed", px.subjects, bad, "not a sha256sum record"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			code := runIn(t, e, []string{
				"emit", "vsa",
				"--policy", px.policy, "--trusted-root", px.root,
				"--repo", "acme/widget", "--tag", "v1.2.3",
				"--subjects", tt.subjects, "--sboms", tt.sboms,
				"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
			}, &stdout, &stderr)

			if code != exitUsage || !strings.Contains(stderr.String(), tt.want) {
				t.Fatalf("Run = %d, stderr %q — want %q", code, stderr.String(), tt.want)
			}
		})
	}
}

// TestCosignCheckRefusesWithoutBinary pins the preflight's tooling
// probe: no cosign on PATH is a named refusal, deterministically.
func TestCosignCheckRefusesWithoutBinary(t *testing.T) {
	t.Setenv("PATH", t.TempDir())

	if err := (cosignSigner{}).Check(t.Context()); err == nil {
		t.Fatal("Check passed with no cosign on PATH")
	}
}

// TestEmitGitPreflightAdapters drives the two preflight adapters over
// a real repository: the committer probe answers, and a repo with no
// notes ref refuses the push proof.
func TestEmitGitPreflightAdapters(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	for _, args := range [][]string{
		{"init", "-q"},
		{"-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "seed"},
	} {
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...) //nolint:gosec // test fixture
		cmd.Env = gitrepo.Env()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}

	g, err := openEmitGit(t.Context(), dir, "refs/notes/commits", "origin", "")
	if err != nil {
		t.Fatalf("openEmitGit = %v", err)
	}

	if err := g.CommitterIdent(t.Context()); err == nil {
		// A hermetic repo may lack identity; either answer exercises
		// the adapter — the assertion is on the push proof below.
		t.Log("committer identity present")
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
		dir, notesRef, remote, branch, name, email string
		called                                     bool
	}

	e := newTestEnv(t)
	e.cloneEmitGit = func(
		_ context.Context, dir, notesRef, remote, _, branch, name, email string,
	) (emit.Git, error) {
		got.dir, got.notesRef, got.remote = dir, notesRef, remote
		got.branch, got.name, got.email = branch, name, email
		got.called = true

		return nil, errors.New("stop here: the wiring is what this row proves")
	}

	ea := &emitArgs{
		clone:     "https://example.test/acme/widget.git",
		ref:       "refs/heads/main",
		committer: "source-attest <attest@example.test>",
		p:         policyNamingNotesRef("refs/notes/ledger"),
	}

	work := t.TempDir()

	if _, err := emitRepo(t.Context(), e, ea, "tok", work); err == nil {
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

	if got.name != "source-attest" || got.email != "attest@example.test" {
		t.Errorf("committer = %q <%q>", got.name, got.email)
	}
}

// Without --clone nothing networks before the push: the tree must
// already exist, which keeps the no-network default a property rather
// than a habit.
func TestEmitWithoutCloneDoesNotNetwork(t *testing.T) {
	cloned := false
	e := newTestEnv(t)
	e.cloneEmitGit = func(context.Context, string, string, string, string, string, string, string) (emit.Git, error) {
		cloned = true

		return nil, errors.New("must not be called")
	}

	opened := false
	e.openEmitGit = func(context.Context, string, string, string, string) (emit.Git, error) {
		opened = true

		return nil, errors.New("stop here")
	}

	ea := &emitArgs{gitDir: "/existing", ref: "refs/heads/main", p: policyNamingNotesRef("refs/notes/commits")}
	if _, err := emitRepo(t.Context(), e, ea, "", t.TempDir()); err == nil {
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
			args: emitArgs{clone: "u", committer: "n <e>"},
			want: `emit: policy: "" is not a protected branch — source.protectedBranches declares refs/heads/main`,
		},
		{
			name: "an existing tree and a branch nothing protects",
			args: emitArgs{gitDir: "/existing", ref: "refs/heads/next"},
			want: `emit: policy: "refs/heads/next" is not a protected branch`,
		},
		{
			name: "a committer that is not Name <email>",
			args: emitArgs{clone: "u", ref: "refs/heads/main", committer: "nobody"},
			want: "is not `Name <email>`",
		},
		{
			name: "a committer naming no author",
			args: emitArgs{clone: "u", ref: "refs/heads/main", committer: " <e>"},
			want: "names no author",
		},
		{
			name: "a clone with no committer at all",
			args: emitArgs{clone: "u", ref: "refs/heads/main"},
			want: "is not `Name <email>`",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ea := tt.args
			ea.p = policyNamingNotesRef("refs/notes/commits")

			_, err := emitRepo(t.Context(), newTestEnv(t), &ea, "", t.TempDir())
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("emitRepo = %v, want it to mention %q", err, tt.want)
			}
		})
	}
}

// gitAt returns a runner for real git in dir, echoing output — the
// end-to-end clone test builds and inspects real repositories.
func gitAt(t *testing.T, dir string) func(...string) string {
	t.Helper()

	return func(args ...string) string {
		t.Helper()

		cmd := exec.CommandContext(t.Context(), "git", //nolint:gosec // fixed executable, test-owned args
			append([]string{"-C", dir}, args...)...)
		cmd.Env = gitrepo.Env(
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
		)

		var out bytes.Buffer

		cmd.Stdout, cmd.Stderr = &out, &out

		if err := cmd.Run(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out.String())
		}

		return strings.TrimSpace(out.String())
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
	e := scriptedEnv(t, scriptedBV{}, scriptedStore{})
	t.Setenv("GITHUB_WORKFLOW_REF", "acme/widget/.github/workflows/source-attest.yml@refs/heads/main")
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")

	e.signs(fakeEmitSigner{})
	e.stamps(time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC))

	// A bare remote seeded with one commit on main and NO ledger —
	// the fresh repository every genesis run meets.
	remoteDir := t.TempDir()
	gitAt(t, remoteDir)("init", "-q", "--bare")

	seed := gitWorld(t)
	seedGit := gitAt(t, seed)
	seedGit("remote", "add", "origin", remoteDir)
	seedGit("push", "-q", "origin", "main")
	tip := seedGit("rev-parse", "HEAD")

	px := emitFiles(t)

	var stdout, stderr bytes.Buffer

	code := runIn(t, e, []string{
		"emit", "chain",
		"--policy", px.policy, "--trusted-root", px.root,
		"--repo", "acme/widget",
		"--clone", remoteDir,
		"--committer", "source-attest <attest@example.test>",
		"--ref", "refs/heads/main",
		"--rev", tip, "--claims", px.claims,
		"--actor", "octocat", "--actor-id", "583231",
		"--machinery-digest", strings.Repeat("b", 40),
		"--policy-uri", "https://github.com/acme/canon/blob/x/slsa/policy.json",
		"--genesis",
	}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("Run = %d, stderr: %s", code, stderr.String())
	}

	// The push landed: the REMOTE now carries the founded ledger,
	// with a note on the attested revision.
	remoteGit := gitAt(t, remoteDir)
	if ref := remoteGit("rev-parse", "--verify", "refs/notes/commits"); ref == "" {
		t.Fatal("the remote has no ledger after a genesis emit")
	}

	if listing := remoteGit("notes", "--ref", "refs/notes/commits", "list", tip); listing == "" {
		t.Errorf("no note on the attested revision %s", tip)
	}
}
