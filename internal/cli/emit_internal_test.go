// Internal tests for the emit verb's dispatch: the effect seams are
// swapped for scripted fakes so every guard and exit path is a table
// row. The engine itself is proven in internal/emit; the render in
// internal/verify.

package cli

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/monumental-archive/stele/internal/emit"
	"github.com/monumental-archive/stele/internal/gitrepo"
	"github.com/monumental-archive/stele/internal/policy"
	"github.com/monumental-archive/stele/internal/standin"
	"github.com/monumental-archive/stele/internal/verify"
)

const emitRev = "1111111111111111111111111111111111111111"

// fakeEmitGit is a one-commit history with no notes — the genesis
// case, the shortest full path through the engine.
type fakeEmitGit struct {
	notes map[string][]byte
}

// HistoryAt is the history as it stands: a run takes it before it
// writes, so it holds the notes by value.
//
//nolint:ireturn // the engine's own seam: verify.HistorySource declares it
func (g *fakeEmitGit) HistoryAt(string) (verify.History, error) {
	return lineHistory{line: []string{emitRev}, notes: maps.Clone(g.notes)}, nil
}

func (g *fakeEmitGit) CommitterIdent() error { return nil }

func (g *fakeEmitGit) DryRunPushNotes(string) error      { return nil }
func (g *fakeEmitGit) Parents(string) ([]string, error)  { return nil, nil }
func (g *fakeEmitGit) CommitTime(string) (string, error) { return "2026-08-01T00:00:00Z", nil }
func (g *fakeEmitGit) IsAncestor(string, string) (bool, error) {
	return true, nil
}

func (g *fakeEmitGit) Note(rev string) ([]byte, error) {
	return g.notes[rev], nil
}

func (g *fakeEmitGit) AddNote(rev string, note []byte) error {
	g.notes[rev] = append(bytes.TrimRight(note, "\n"), '\n')

	return nil
}

func (g *fakeEmitGit) FetchNotes() error { return nil }
func (g *fakeEmitGit) PushNotes() error  { return nil }

// lineHistory is a scripted first-parent line, newest first, and the
// notes on it.
type lineHistory struct {
	line  []string
	notes map[string][]byte
}

func (h lineHistory) Start() string { return h.line[0] }

func (h lineHistory) Parent(rev string) (string, error) {
	i := slices.Index(h.line, rev)
	if i < 0 {
		return "", errUnusedSeam
	}

	if i == len(h.line)-1 {
		return "", nil
	}

	return h.line[i+1], nil
}

func (h lineHistory) Note(rev string) []byte { return h.notes[rev] }

func (h lineHistory) Noted() []string { return slices.Collect(maps.Keys(h.notes)) }

// fakeEmitSigner mirrors the emit package's test signer: a bundle the
// scripted verifier accepts unconditionally.
type fakeEmitSigner struct{}

func (fakeEmitSigner) Sign([]byte) ([]byte, error) {
	return []byte(`{"scripted": "bundle"}`), nil
}

func (fakeEmitSigner) Check() error { return nil }

// swapEmit installs the emit seams for one test.
func swapEmit(t *testing.T, g emit.Git, gitErr error) {
	t.Helper()

	// CI itself runs under a workflow ref; the guard under test must
	// see the caller's scripted world, not the harness's own identity.
	// The scripted world's reserved identity, since an absent ref is
	// now a refusal in its own right (stele#69 item 4).
	t.Setenv("GITHUB_WORKFLOW_REF", "acme/widget/.github/workflows/source-attest.yml@refs/heads/main")

	origSigner, origGit, origNow := newSigner, openEmitGit, emitNow

	newSigner = func(string) emit.Signer { return fakeEmitSigner{} }
	openEmitGit = func(string, string, string, string) (emit.Git, error) {
		if gitErr != nil {
			return nil, gitErr
		}

		return g, nil
	}
	emitNow = func() time.Time { return time.Date(2026, 8, 15, 12, 0, 0, 0, time.UTC) }

	t.Cleanup(func() {
		newSigner, openEmitGit, emitNow = origSigner, origGit, origNow
	})
}

// emitFiles adds the chain mode's claims payload to the shared
// fixture files.
//
//nolint:gocritic // unnamedResult: the fixture pair reads clearly at every call site
func emitFiles(t *testing.T) (paths, string) {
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

	return px, claims
}

func chainArgs(px paths, claims string) []string {
	return []string{
		"emit", "chain",
		"--policy", px.policy, "--trusted-root", px.root,
		"--repo", "acme/widget", "--git-dir", "ignored-by-the-seam",
		"--rev", emitRev, "--claims", claims,
		"--actor", "octocat", "--actor-id", "583231",
		"--machinery-digest", strings.Repeat("b", 40),
		"--policy-uri", "https://github.com/acme/canon/blob/x/slsa/verify-policy.json",
		"--genesis",
	}
}

func TestEmitChainPasses(t *testing.T) {
	swap(t, scriptedBV{}, scriptedStore{})

	g := &fakeEmitGit{notes: map[string][]byte{}}
	swapEmit(t, g, nil)

	px, claims := emitFiles(t)

	var stdout, stderr bytes.Buffer

	code := Run(chainArgs(px, claims), &stdout, &stderr)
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
	swap(t, scriptedBV{}, scriptedStore{})

	g := &fakeEmitGit{notes: map[string][]byte{}}
	swapEmit(t, g, nil)

	px, claims := emitFiles(t)

	// Not genesis, and no genesis link on the history: the engine
	// refuses and the process reports it as a verification failure.
	args := chainArgs(px, claims)
	args = args[:len(args)-1] // drop --genesis

	var stdout, stderr bytes.Buffer

	code := Run(args, &stdout, &stderr)
	if code != exitRefused || !strings.Contains(stderr.String(), "no genesis link") {
		t.Fatalf("Run = %d, stderr %q — want the engine refusal", code, stderr.String())
	}
}

func TestEmitChainGitOpenFailure(t *testing.T) {
	swap(t, scriptedBV{}, scriptedStore{})
	swapEmit(t, nil, errors.New("not a repository"))

	px, claims := emitFiles(t)

	var stdout, stderr bytes.Buffer

	code := Run(chainArgs(px, claims), &stdout, &stderr)
	if code != exitRefused || !strings.Contains(stderr.String(), "not a repository") {
		t.Fatalf("Run = %d, stderr %q — want the open failure", code, stderr.String())
	}
}

func TestEmitVSARefusalExitsOne(t *testing.T) {
	swap(t, scriptedBV{}, scriptedStore{err: errors.New("store torn")})

	px := files(t)

	var stdout, stderr bytes.Buffer

	code := Run([]string{
		"emit", "vsa",
		"--policy", px.policy, "--trusted-root", px.root,
		"--repo", "acme/widget", "--tag", "v1.2.3",
		"--subjects", px.subjects, "--sboms", px.subjects,
		"--signer-digest", strings.Repeat("a", 40), "--machinery-digest", strings.Repeat("b", 40),
		"--policy-uri", "https://github.com/acme/canon/blob/x/slsa/verify-policy.json",
	}, &stdout, &stderr)

	if code != exitRefused || !strings.Contains(stderr.String(), "store torn") {
		t.Fatalf("Run = %d, stderr %q — want the store refusal", code, stderr.String())
	}
}

func TestEmitUsageRefusals(t *testing.T) {
	swap(t, scriptedBV{}, scriptedStore{})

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

			if code := Run(tt.args, &stdout, &stderr); code != exitUsage {
				t.Fatalf("Run = %d, want %d (stderr: %s)", code, exitUsage, stderr.String())
			}

			if !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("stderr = %q, want it to name %q", stderr.String(), tt.want)
			}
		})
	}
}

func TestEmitOutputFailures(t *testing.T) {
	swap(t, scriptedBV{}, scriptedStore{})

	g := &fakeEmitGit{notes: map[string][]byte{}}
	swapEmit(t, g, nil)

	px, claims := emitFiles(t)

	t.Run("dead stdout during a passing run", func(t *testing.T) {
		var stderr bytes.Buffer

		if code := Run(chainArgs(px, claims), failWriterI{}, &stderr); code != exitIO {
			t.Fatalf("Run = %d, want %d", code, exitIO)
		}
	})

	t.Run("dead stderr on a usage error", func(t *testing.T) {
		if code := Run([]string{"emit"}, failWriterI{}, failWriterI{}); code != exitIO {
			t.Fatalf("Run = %d, want %d", code, exitIO)
		}

		if code := Run([]string{"emit", "conjure"}, failWriterI{}, failWriterI{}); code != exitIO {
			t.Fatalf("Run = %d, want %d", code, exitIO)
		}
	})
}

// TestCosignSigner proves the exec seam against a stand-in cosign on
// PATH (internal/standin — never a written script, stele#320): the
// success path (bundle read back) and the failure path (non-zero exit
// surfaces cosign's own words).
func TestCosignSigner(t *testing.T) {
	dir := standin.Plant(t, "cosign", &standin.Spec{WriteAfter: "--bundle", Write: `{"stub":"bundle"}`})
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	s := newSigner(t.TempDir())

	bundle, err := s.Sign([]byte(`{"the":"payload"}`))
	if err != nil {
		t.Fatalf("Sign = %v", err)
	}

	if string(bundle) != `{"stub":"bundle"}` {
		t.Errorf("Sign returned %q, want the bundle the tool wrote", bundle)
	}

	failing := standin.Plant(t, "cosign", &standin.Spec{Stderr: "no ambient identity\n", Exit: 1})
	t.Setenv("PATH", failing+string(os.PathListSeparator)+os.Getenv("PATH"))

	if _, err := s.Sign([]byte(`{}`)); err == nil || !strings.Contains(err.Error(), "no ambient identity") {
		t.Errorf("Sign = %v, want cosign's own failure words", err)
	}
}

// TestEmitGitWrapper proves the currying seam over a real repository:
// fetch and push reach the named remote.
func TestEmitGitWrapper(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	run := func(args ...string) {
		t.Helper()

		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...) //nolint:gosec,noctx // test-owned args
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
	run2 := exec.Command("git", "-C", remote, "init", "-q", "--bare") //nolint:gosec,noctx // test-owned args
	run2.Env = gitrepo.Env()
	if out, err := run2.CombinedOutput(); err != nil {
		t.Fatalf("git init --bare: %v: %s", err, out)
	}

	run("remote", "add", "origin", remote)

	g, err := openEmitGit(dir, "refs/notes/commits", "origin", "")
	if err != nil {
		t.Fatalf("openEmitGit = %v", err)
	}

	if err := g.PushNotes(); err != nil {
		t.Errorf("PushNotes = %v", err)
	}

	if err := g.FetchNotes(); err != nil {
		t.Errorf("FetchNotes = %v", err)
	}

	if _, err := openEmitGit(t.TempDir(), "refs/notes/commits", "origin", ""); err == nil {
		t.Error("openEmitGit accepted a directory git does not recognise")
	}
}

func TestEmitVSAManifestRefusals(t *testing.T) {
	swap(t, scriptedBV{}, scriptedStore{})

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

			code := Run([]string{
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

	if err := (cosignSigner{}).Check(); err == nil {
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

	g, err := openEmitGit(dir, "refs/notes/commits", "origin", "")
	if err != nil {
		t.Fatalf("openEmitGit = %v", err)
	}

	if err := g.CommitterIdent(); err == nil {
		// A hermetic repo may lack identity; either answer exercises
		// the adapter — the assertion is on the push proof below.
		t.Log("committer identity present")
	}

	if err := g.DryRunPushNotes("0000000000000000000000000000000000000000"); err == nil {
		t.Fatal("a repository with no notes ref proved a push")
	}
}

// policyNamingNotesRef is a policy whose source section names one
// ledger — the value --clone must derive its fetch refspec from.
func policyNamingNotesRef(ref string) *policy.Policy {
	return &policy.Policy{Source: &policy.Source{NotesRef: &ref}}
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

	previous := cloneEmitGit
	cloneEmitGit = func(dir, notesRef, remote, _, branch, name, email string) (emit.Git, error) {
		got.dir, got.notesRef, got.remote = dir, notesRef, remote
		got.branch, got.name, got.email = branch, name, email
		got.called = true

		return nil, errors.New("stop here: the wiring is what this row proves")
	}

	t.Cleanup(func() { cloneEmitGit = previous })

	ea := &emitArgs{
		clone:     "https://example.test/acme/widget.git",
		ref:       "refs/heads/main",
		committer: "source-attest <attest@example.test>",
		p:         policyNamingNotesRef("refs/notes/ledger"),
	}

	work := t.TempDir()

	if _, err := emitRepo(ea, "tok", work); err == nil {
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
	previousClone := cloneEmitGit
	cloneEmitGit = func(string, string, string, string, string, string, string) (emit.Git, error) {
		cloned = true

		return nil, errors.New("must not be called")
	}

	opened := false
	previousOpen := openEmitGit
	openEmitGit = func(string, string, string, string) (emit.Git, error) {
		opened = true

		return nil, errors.New("stop here")
	}

	t.Cleanup(func() { cloneEmitGit, openEmitGit = previousClone, previousOpen })

	ea := &emitArgs{gitDir: "/existing", p: policyNamingNotesRef("refs/notes/commits")}
	if _, err := emitRepo(ea, "", t.TempDir()); err == nil {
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
			want: "--clone needs --ref",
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

			_, err := emitRepo(&ea, "", t.TempDir())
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

		cmd := exec.Command("git", //nolint:gosec,noctx // fixed executable, test-owned args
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
// seam stubbed: the outage shipped because the seams hid the real
// path from every test, so the real path is now a tested path —
// engine-owned scratch materialization, the bare init, the strict
// branch fetch, the ledger probe on an unfounded chain (genesis),
// the note write and the push back to the remote. Only the signer,
// the bundle verifier and the clock are scripted.
func TestEmitChainClonesForReal(t *testing.T) {
	swap(t, scriptedBV{}, scriptedStore{})
	t.Setenv("GITHUB_WORKFLOW_REF", "acme/widget/.github/workflows/source-attest.yml@refs/heads/main")
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")

	origSigner, origNow := newSigner, emitNow

	newSigner = func(string) emit.Signer { return fakeEmitSigner{} }
	emitNow = func() time.Time { return time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC) }

	t.Cleanup(func() { newSigner, emitNow = origSigner, origNow })

	// A bare remote seeded with one commit on main and NO ledger —
	// the fresh repository every genesis run meets.
	remoteDir := t.TempDir()
	gitAt(t, remoteDir)("init", "-q", "--bare")

	seed := gitWorld(t)
	seedGit := gitAt(t, seed)
	seedGit("remote", "add", "origin", remoteDir)
	seedGit("push", "-q", "origin", "main")
	tip := seedGit("rev-parse", "HEAD")

	px, claims := emitFiles(t)

	var stdout, stderr bytes.Buffer

	code := Run([]string{
		"emit", "chain",
		"--policy", px.policy, "--trusted-root", px.root,
		"--repo", "acme/widget",
		"--clone", remoteDir,
		"--committer", "source-attest <attest@example.test>",
		"--ref", "refs/heads/main",
		"--rev", tip, "--claims", claims,
		"--actor", "octocat", "--actor-id", "583231",
		"--machinery-digest", strings.Repeat("b", 40),
		"--policy-uri", "https://github.com/acme/canon/blob/x/slsa/verify-policy.json",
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
